package awgconf

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ParseAny accepts a .conf text or an AmneziaVPN vpn:// link.
func ParseAny(input string) (*Config, []string, error) {
	s := strings.TrimSpace(input)
	if strings.HasPrefix(strings.ToLower(s), "vpn://") {
		text, err := DecodeVPNLink(s)
		if err != nil {
			return nil, nil, err
		}
		return Parse(text)
	}
	return Parse(s)
}

// DecodeVPNLink converts an AmneziaVPN vpn:// link into .conf text.
//
// Format: "vpn://" + base64url( [4-byte BE length] + zlib(JSON) ) (Qt qCompress),
// or plain base64url JSON. The JSON holds containers[].awg.last_config (a JSON
// string) whose "config" field is the wg-quick text.
func DecodeVPNLink(link string) (string, error) {
	payload := strings.TrimSpace(link[len("vpn://"):])
	payload = strings.TrimRight(payload, "=")
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(payload)
		if err != nil {
			return "", fmt.Errorf("vpn://: не base64: %v", err)
		}
	}
	data := raw
	if len(raw) > 4 {
		if z, err := zlib.NewReader(bytes.NewReader(raw[4:])); err == nil {
			if d, err := io.ReadAll(io.LimitReader(z, 8<<20)); err == nil {
				data = d
			}
		}
	}
	if !json.Valid(data) {
		if z, err := zlib.NewReader(bytes.NewReader(raw)); err == nil {
			if d, err := io.ReadAll(io.LimitReader(z, 8<<20)); err == nil {
				data = d
			}
		}
	}
	if !json.Valid(data) {
		return "", errors.New("vpn://: не удалось распаковать содержимое")
	}
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return "", fmt.Errorf("vpn://: %v", err)
	}
	dns1, _ := root["dns1"].(string)
	dns2, _ := root["dns2"].(string)

	var lastConfigs []string
	if cs, ok := root["containers"].([]any); ok {
		for _, c := range cs {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			for _, v := range cm {
				if proto, ok := v.(map[string]any); ok {
					if lc, ok := proto["last_config"].(string); ok && lc != "" {
						lastConfigs = append(lastConfigs, lc)
					}
				}
			}
		}
	}
	// some exports put the config directly at the top level
	if c, ok := root["config"].(string); ok && strings.Contains(c, "[Interface]") {
		return fillDNS(c, dns1, dns2), nil
	}
	for _, lc := range lastConfigs {
		var m map[string]any
		if err := json.Unmarshal([]byte(lc), &m); err != nil {
			if strings.Contains(lc, "[Interface]") {
				return fillDNS(lc, dns1, dns2), nil
			}
			continue
		}
		if c, ok := m["config"].(string); ok && strings.Contains(c, "[Interface]") {
			return fillDNS(c, dns1, dns2), nil
		}
	}
	return "", errors.New("vpn://: в ссылке нет конфигурации AmneziaWG/WireGuard")
}

func fillDNS(conf, dns1, dns2 string) string {
	if dns1 == "" {
		dns1 = "1.1.1.1"
	}
	if dns2 == "" {
		dns2 = "1.0.0.1"
	}
	conf = strings.ReplaceAll(conf, "$PRIMARY_DNS", dns1)
	conf = strings.ReplaceAll(conf, "$SECONDARY_DNS", dns2)
	return conf
}
