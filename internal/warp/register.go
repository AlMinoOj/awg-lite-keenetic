// Package warp registers Cloudflare WARP accounts, builds AmneziaWG profiles
// compatible with WARP, and scans for working endpoints.
package warp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
)

// PeerPublicKey is the well-known WARP server key (fallback).
const PeerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

const (
	apiBase   = "https://api.cloudflareclient.com/v0i1909051800"
	userAgent = "okhttp/3.12.1"
)

// Account is a registered WARP device.
type Account struct {
	ID         string    `json:"id"`
	Token      string    `json:"token"`
	PrivateKey string    `json:"private_key"`
	PublicKey  string    `json:"public_key"`
	PeerKey    string    `json:"peer_key"`
	AddrV4     string    `json:"addr_v4"`
	Created    time.Time `json:"created"`
}

// GenKey returns a new X25519 key pair (base64).
func GenKey() (priv, pub string, err error) {
	var k [32]byte
	if _, err = rand.Read(k[:]); err != nil {
		return
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	p, err := curve25519.X25519(k[:], curve25519.Basepoint)
	if err != nil {
		return
	}
	return base64.StdEncoding.EncodeToString(k[:]), base64.StdEncoding.EncodeToString(p), nil
}

type regResponse struct {
	Result *struct {
		ID     string `json:"id"`
		Token  string `json:"token"`
		Config struct {
			Peers []struct {
				PublicKey string `json:"public_key"`
			} `json:"peers"`
			Interface struct {
				Addresses struct {
					V4 string `json:"v4"`
				} `json:"addresses"`
			} `json:"interface"`
		} `json:"config"`
	} `json:"result"`
	ID     string `json:"id"`
	Token  string `json:"token"`
	Config *struct {
		Peers []struct {
			PublicKey string `json:"public_key"`
		} `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

// Register creates a new WARP account. client may be nil (default client).
func Register(ctx context.Context, client *http.Client) (*Account, error) {
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	priv, pub, err := GenKey()
	if err != nil {
		return nil, err
	}
	body := map[string]any{
		"install_id": "",
		"tos":        time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"key":        pub,
		"fcm_token":  "",
		"type":       "ios",
		"locale":     "en_US",
	}
	var rr regResponse
	if err := call(ctx, client, http.MethodPost, apiBase+"/reg", "", body, &rr); err != nil {
		return nil, fmt.Errorf("регистрация WARP: %w", err)
	}
	acc := &Account{PrivateKey: priv, PublicKey: pub, Created: time.Now()}
	if rr.Result != nil {
		acc.ID, acc.Token = rr.Result.ID, rr.Result.Token
		if len(rr.Result.Config.Peers) > 0 {
			acc.PeerKey = rr.Result.Config.Peers[0].PublicKey
		}
		acc.AddrV4 = rr.Result.Config.Interface.Addresses.V4
	} else {
		acc.ID, acc.Token = rr.ID, rr.Token
		if rr.Config != nil {
			if len(rr.Config.Peers) > 0 {
				acc.PeerKey = rr.Config.Peers[0].PublicKey
			}
			acc.AddrV4 = rr.Config.Interface.Addresses.V4
		}
	}
	if acc.ID == "" || acc.Token == "" {
		return nil, errors.New("регистрация WARP: в ответе нет id/token")
	}
	if acc.PeerKey == "" {
		acc.PeerKey = PeerPublicKey
	}
	if acc.AddrV4 == "" {
		acc.AddrV4 = "172.16.0.2"
	}
	// enable WARP (best effort, the account works without it on most edges)
	var ignore json.RawMessage
	_ = call(ctx, client, http.MethodPatch, apiBase+"/reg/"+acc.ID, acc.Token, map[string]any{"warp_enabled": true}, &ignore)
	return acc, nil
}

func call(ctx context.Context, client *http.Client, method, url, token string, body any, out any) error {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(time.Duration(attempt) * 2 * time.Second):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		b, _ := json.Marshal(body)
		req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(b))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("CF-Client-Version", "a-6.30-3596")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		resp.Body.Close()
		if resp.StatusCode == 429 || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		if resp.StatusCode >= 300 {
			return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
		}
		return json.Unmarshal(data, out)
	}
	return lastErr
}
