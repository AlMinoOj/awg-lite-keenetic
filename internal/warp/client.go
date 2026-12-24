package warp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// APIOptions controls how the Cloudflare registration API is reached. The API
// host is often blocked by SNI, so by default the TLS ClientHello is split so
// that the hostname never appears whole in one TLS record / TCP segment.
type APIOptions struct {
	Proxy    string // http://, https:// or socks5:// URL (optional)
	Iface    string // bind to this interface, e.g. an existing tunnel (optional)
	Fragment bool   // try fragmented ClientHello first
}

// Strategy is one way to reach the API.
type Strategy struct {
	Name   string
	Client *http.Client
}

// Strategies returns the ordered list of ways to reach the API.
func Strategies(o APIOptions) []Strategy {
	var out []Strategy
	if o.Proxy != "" {
		out = append(out, Strategy{"прокси " + redactURL(o.Proxy), newClient(o, false)})
		return out
	}
	if o.Fragment {
		out = append(out, Strategy{"фрагментация TLS", newClient(o, true)})
	}
	out = append(out, Strategy{"напрямую", newClient(o, false)})
	return out
}

func redactURL(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.User == nil {
		return s
	}
	u.User = url.User("***")
	return u.String()
}

func rootPool() *x509.CertPool {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	// Entware keeps its CA bundle under /opt, which Go does not look at.
	for _, f := range []string{"/opt/etc/ssl/certs/ca-certificates.crt", "/opt/etc/ssl/cert.pem"} {
		if b, err := os.ReadFile(f); err == nil {
			pool.AppendCertsFromPEM(b)
		}
	}
	return pool
}

func newClient(o APIOptions, fragment bool) *http.Client {
	d := &net.Dialer{Timeout: 8 * time.Second, Control: bindControl(o.Iface)}
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{RootCAs: rootPool(), MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 10 * time.Second,
		ForceAttemptHTTP2:   false,
		DisableKeepAlives:   true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			// resolve with public DNS fallback
			ips, err := lookupIPv4(ctx, host)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range ips {
				c, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(ip, port))
				if err != nil {
					lastErr = err
					continue
				}
				if fragment {
					if tc, ok := c.(*net.TCPConn); ok {
						_ = tc.SetNoDelay(true)
					}
					return &fragConn{Conn: c}, nil
				}
				return c, nil
			}
			return nil, lastErr
		},
	}
	if o.Proxy != "" {
		if u, err := url.Parse(o.Proxy); err == nil {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	return &http.Client{Transport: tr, Timeout: 20 * time.Second}
}

var lookupIPv4 = func(ctx context.Context, host string) ([]string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []string{host}, nil
	}
	try := func(r *net.Resolver) ([]string, error) {
		c, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		ips, err := r.LookupIP(c, "ip4", host)
		if err != nil {
			return nil, err
		}
		var out []string
		for _, ip := range ips {
			out = append(out, ip.String())
		}
		if len(out) == 0 {
			return nil, errors.New("нет IPv4")
		}
		return out, nil
	}
	if ips, err := try(net.DefaultResolver); err == nil {
		return ips, nil
	}
	var lastErr error
	for _, srv := range []string{"1.1.1.1:53", "8.8.8.8:53", "77.88.8.8:53"} {
		srv := srv
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var dl net.Dialer
			return dl.DialContext(ctx, "udp", srv)
		}}
		ips, err := try(r)
		if err == nil {
			return ips, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("DNS %s: %w", host, lastErr)
}

// fragConn splits the first TLS record (the ClientHello) into several TLS
// records, cutting through the SNI hostname, and sends each in its own TCP
// segment. Servers must accept handshake messages fragmented across records
// (RFC 8446 §5.1); simple DPI that matches the SNI in one packet does not.
type fragConn struct {
	net.Conn
	done bool
}

func (c *fragConn) Write(b []byte) (int, error) {
	if c.done || len(b) < 6 || b[0] != 0x16 {
		return c.Conn.Write(b)
	}
	c.done = true
	recLen := int(b[3])<<8 | int(b[4])
	if 5+recLen > len(b) || recLen < 8 {
		return c.Conn.Write(b)
	}
	payload := b[5 : 5+recLen]
	var cuts []int
	if i := bytes.Index(payload, []byte("cloudflareclient")); i > 0 {
		cuts = []int{1, i + 3, i + 9}
	} else {
		cuts = []int{1, len(payload) / 2}
	}
	prev := 0
	var parts [][]byte
	for _, cpos := range cuts {
		if cpos > prev && cpos < len(payload) {
			parts = append(parts, payload[prev:cpos])
			prev = cpos
		}
	}
	parts = append(parts, payload[prev:])
	for i, p := range parts {
		rec := make([]byte, 5+len(p))
		rec[0], rec[1], rec[2] = 0x16, b[1], b[2]
		rec[3], rec[4] = byte(len(p)>>8), byte(len(p))
		copy(rec[5:], p)
		if _, err := c.Conn.Write(rec); err != nil {
			return 0, err
		}
		if i < len(parts)-1 {
			time.Sleep(15 * time.Millisecond)
		}
	}
	if rest := b[5+recLen:]; len(rest) > 0 {
		if _, err := c.Conn.Write(rest); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

// RegisterAuto tries every strategy in order until one succeeds.
func RegisterAuto(ctx context.Context, o APIOptions, logf func(string, ...any)) (*Account, error) {
	var errs []string
	for _, s := range Strategies(o) {
		acc, err := Register(ctx, s.Client)
		if err == nil {
			if logf != nil {
				logf("регистрация WARP прошла (%s)", s.Name)
			}
			return acc, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if logf != nil {
			logf("регистрация WARP (%s): %v", s.Name, err)
		}
		errs = append(errs, s.Name+": "+err.Error())
	}
	return nil, errors.New(strings.Join(errs, "; "))
}
