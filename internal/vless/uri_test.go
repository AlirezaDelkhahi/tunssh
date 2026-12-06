package vless

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/AlirezaDelkhahi/tunssh/internal/profile"
)

func TestParseURIValidCases(t *testing.T) {
	t.Parallel()

	rawPBK := strings.Repeat("a", 32)
	b64URLPBK := base64.RawURLEncoding.EncodeToString([]byte(rawPBK))
	b64StdPBK := base64.StdEncoding.EncodeToString([]byte(rawPBK))
	validUUID := "11111111-2222-4333-8444-555555555555"

	tests := []struct {
		name     string
		uri      string
		wantName string
		wantHost string
		wantPort int
		wantUUID string
		checkCfg func(t *testing.T, cfg profile.VLESSConfig)
	}{
		{
			name:     "reality_vision_tcp_ipv4",
			uri:      "vless://" + validUUID + "@203.0.113.10:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=" + b64StdPBK + "&sid=01ab23cd&spx=%2Fhome%3Fv%3D1&type=tcp&flow=xtls-rprx-vision#Iran%20Relay%201",
			wantName: "Iran Relay 1",
			wantHost: "203.0.113.10",
			wantPort: 443,
			wantUUID: validUUID,
			checkCfg: func(t *testing.T, cfg profile.VLESSConfig) {
				t.Helper()
				if cfg.Encryption != "none" {
					t.Fatalf("Encryption = %q, want none", cfg.Encryption)
				}
				if cfg.Security != "reality" {
					t.Fatalf("Security = %q, want reality", cfg.Security)
				}
				if cfg.Network != "tcp" {
					t.Fatalf("Network = %q, want tcp", cfg.Network)
				}
				if cfg.Flow != "xtls-rprx-vision" {
					t.Fatalf("Flow = %q, want xtls-rprx-vision", cfg.Flow)
				}
				if cfg.SNI != "www.microsoft.com" {
					t.Fatalf("SNI = %q, want www.microsoft.com", cfg.SNI)
				}
				if cfg.Fingerprint != "chrome" {
					t.Fatalf("Fingerprint = %q, want chrome", cfg.Fingerprint)
				}
				if cfg.PublicKey != b64URLPBK {
					t.Fatalf("PublicKey = %q, want normalized %q", cfg.PublicKey, b64URLPBK)
				}
				if cfg.ShortID != "01ab23cd" {
					t.Fatalf("ShortID = %q, want 01ab23cd", cfg.ShortID)
				}
				if cfg.SpiderX != "/home?v=1" {
					t.Fatalf("SpiderX = %q, want /home?v=1", cfg.SpiderX)
				}
				if !cfg.EnableUDP {
					t.Fatal("EnableUDP = false, want true")
				}
			},
		},
		{
			name:     "ipv6_raw_normalized_to_tcp_default_name",
			uri:      "VLESS://" + strings.ToUpper(validUUID) + "@[::1]:8443?type=raw&security=none",
			wantName: "[::1]:8443",
			wantHost: "::1",
			wantPort: 8443,
			wantUUID: validUUID,
			checkCfg: func(t *testing.T, cfg profile.VLESSConfig) {
				t.Helper()
				if cfg.Network != "tcp" {
					t.Fatalf("Network = %q, want tcp", cfg.Network)
				}
				if cfg.Security != "none" {
					t.Fatalf("Security = %q, want none", cfg.Security)
				}
				if cfg.Encryption != "none" {
					t.Fatalf("Encryption = %q, want none", cfg.Encryption)
				}
				if !cfg.EnableUDP {
					t.Fatal("EnableUDP = false, want true")
				}
			},
		},
		{
			name:     "tls_ws_alpn_allowInsecure_1",
			uri:      "vless://" + validUUID + "@cdn.example.com:443?type=ws&security=tls&sni=cdn.example.com&host=ws.example.com&path=%2Fws%3Fed%3D2048&alpn=h2%2C%20http%2F1.1&allowInsecure=1#WS%20Node",
			wantName: "WS Node",
			wantHost: "cdn.example.com",
			wantPort: 443,
			wantUUID: validUUID,
			checkCfg: func(t *testing.T, cfg profile.VLESSConfig) {
				t.Helper()
				if cfg.Network != "ws" || cfg.Security != "tls" {
					t.Fatalf("Network/Security = %q/%q", cfg.Network, cfg.Security)
				}
				if cfg.Host != "ws.example.com" || cfg.Path != "/ws?ed=2048" {
					t.Fatalf("Host/Path = %q/%q", cfg.Host, cfg.Path)
				}
				if len(cfg.ALPN) != 2 || cfg.ALPN[0] != "h2" || cfg.ALPN[1] != "http/1.1" {
					t.Fatalf("ALPN = %#v, want [h2 http/1.1]", cfg.ALPN)
				}
				if !cfg.AllowInsecure {
					t.Fatal("AllowInsecure = false, want true")
				}
			},
		},
		{
			name:     "tls_grpc_servicename_mode",
			uri:      "vless://" + validUUID + "@grpc.example.com:443?type=grpc&security=tls&sni=grpc.example.com&serviceName=tunService&mode=multi&allowInsecure=true#",
			wantName: "grpc.example.com:443",
			wantHost: "grpc.example.com",
			wantPort: 443,
			wantUUID: validUUID,
			checkCfg: func(t *testing.T, cfg profile.VLESSConfig) {
				t.Helper()
				if cfg.Network != "grpc" {
					t.Fatalf("Network = %q, want grpc", cfg.Network)
				}
				if cfg.ServiceName != "tunService" || cfg.Mode != "multi" {
					t.Fatalf("ServiceName/Mode = %q/%q", cfg.ServiceName, cfg.Mode)
				}
				if !cfg.AllowInsecure {
					t.Fatal("AllowInsecure = false, want true")
				}
			},
		},
		{
			name:     "httpupgrade_tls",
			uri:      "vless://" + validUUID + "@edge.example.com:2053?type=httpupgrade&security=tls&sni=edge.example.com&host=app.example.com&path=%2Fupgrade",
			wantName: "edge.example.com:2053",
			wantHost: "edge.example.com",
			wantPort: 2053,
			wantUUID: validUUID,
			checkCfg: func(t *testing.T, cfg profile.VLESSConfig) {
				t.Helper()
				if cfg.Network != "httpupgrade" || cfg.Host != "app.example.com" || cfg.Path != "/upgrade" {
					t.Fatalf("unexpected httpupgrade config: %+v", cfg)
				}
			},
		},
		{
			name:     "xhttp_reality_with_defaults",
			uri:      "vless://" + validUUID + "@198.51.100.7:443?type=xhttp&security=reality&sni=example.org&pbk=" + b64URLPBK + "&path=%2Fxhttp&mode=auto",
			wantName: "198.51.100.7:443",
			wantHost: "198.51.100.7",
			wantPort: 443,
			wantUUID: validUUID,
			checkCfg: func(t *testing.T, cfg profile.VLESSConfig) {
				t.Helper()
				if cfg.Network != "xhttp" || cfg.Security != "reality" || cfg.Mode != "auto" || cfg.Path != "/xhttp" {
					t.Fatalf("unexpected xhttp config: %+v", cfg)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseURI(tc.uri)
			if err != nil {
				t.Fatalf("ParseURI(%q) error = %v", tc.uri, err)
			}
			if got.Name != tc.wantName {
				t.Fatalf("Name = %q, want %q", got.Name, tc.wantName)
			}
			if got.Host != tc.wantHost {
				t.Fatalf("Host = %q, want %q", got.Host, tc.wantHost)
			}
			if got.Port != tc.wantPort {
				t.Fatalf("Port = %d, want %d", got.Port, tc.wantPort)
			}
			if got.UUID != tc.wantUUID {
				t.Fatalf("UUID = %q, want %q", got.UUID, tc.wantUUID)
			}
			if tc.checkCfg != nil {
				tc.checkCfg(t, got.Config)
			}
		})
	}
}

func TestParseURIValidationErrors(t *testing.T) {
	t.Parallel()

	validPBK := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	validUUID := "11111111-2222-4333-8444-555555555555"

	badCases := []struct {
		name string
		uri  string
	}{
		{name: "empty", uri: ""},
		{name: "wrong_scheme", uri: "vmess://" + validUUID + "@1.2.3.4:443"},
		{name: "missing_uuid", uri: "vless://@1.2.3.4:443"},
		{name: "invalid_uuid", uri: "vless://not-a-uuid@1.2.3.4:443"},
		{name: "missing_host", uri: "vless://" + validUUID + "@:443"},
		{name: "missing_port", uri: "vless://" + validUUID + "@1.2.3.4"},
		{name: "port_zero", uri: "vless://" + validUUID + "@1.2.3.4:0"},
		{name: "port_too_high", uri: "vless://" + validUUID + "@1.2.3.4:65536"},
		{name: "unsupported_encryption", uri: "vless://" + validUUID + "@1.2.3.4:443?encryption=aes-128-gcm"},
		{name: "unsupported_type", uri: "vless://" + validUUID + "@1.2.3.4:443?type=kcp"},
		{name: "unsupported_security", uri: "vless://" + validUUID + "@1.2.3.4:443?security=xtls"},
		{name: "reality_missing_sni", uri: "vless://" + validUUID + "@1.2.3.4:443?security=reality&pbk=" + validPBK},
		{name: "reality_missing_pbk", uri: "vless://" + validUUID + "@1.2.3.4:443?security=reality&sni=example.com"},
		{name: "reality_short_pbk", uri: "vless://" + validUUID + "@1.2.3.4:443?security=reality&sni=example.com&pbk=AAAA"},
		{name: "reality_odd_sid", uri: "vless://" + validUUID + "@1.2.3.4:443?security=reality&sni=example.com&pbk=" + validPBK + "&sid=abc"},
		{name: "reality_long_sid", uri: "vless://" + validUUID + "@1.2.3.4:443?security=reality&sni=example.com&pbk=" + validPBK + "&sid=0123456789abcdef01"},
		{name: "reality_nonhex_sid", uri: "vless://" + validUUID + "@1.2.3.4:443?security=reality&sni=example.com&pbk=" + validPBK + "&sid=zzzz"},
		{name: "reality_bad_spx", uri: "vless://" + validUUID + "@1.2.3.4:443?security=reality&sni=example.com&pbk=" + validPBK + "&spx=noslash"},
		{name: "reality_disallowed_ws", uri: "vless://" + validUUID + "@1.2.3.4:443?type=ws&security=reality&sni=example.com&pbk=" + validPBK},
		{name: "reality_disallowed_httpupgrade", uri: "vless://" + validUUID + "@1.2.3.4:443?type=httpupgrade&security=reality&sni=example.com&pbk=" + validPBK},
		{name: "vision_requires_tls_or_reality", uri: "vless://" + validUUID + "@1.2.3.4:443?type=tcp&security=none&flow=xtls-rprx-vision"},
		{name: "vision_requires_tcp", uri: "vless://" + validUUID + "@1.2.3.4:443?type=grpc&security=reality&sni=example.com&pbk=" + validPBK + "&flow=xtls-rprx-vision"},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := ParseURI(tc.uri); err == nil {
				t.Fatalf("ParseURI(%q) unexpectedly succeeded", tc.uri)
			}
		})
	}
}

func TestFormatURIRoundTrip(t *testing.T) {
	t.Parallel()

	pbk := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	uuid := "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"

	cases := []struct {
		name string
		host string
		port int
		cfg  profile.VLESSConfig
	}{
		{
			name: "Reality Server #1",
			host: "203.0.113.50",
			port: 443,
			cfg: profile.VLESSConfig{
				Flow:        "xtls-rprx-vision",
				Encryption:  "none",
				Network:     "tcp",
				Security:    "reality",
				SNI:         "www.cloudflare.com",
				Fingerprint: "firefox",
				PublicKey:   pbk,
				ShortID:     "deadbeef",
				SpiderX:     "/probe?x=1",
				EnableUDP:   true,
			},
		},
		{
			name: "IPv6 TLS WS",
			host: "2001:db8::1",
			port: 8443,
			cfg: profile.VLESSConfig{
				Encryption:    "none",
				Network:       "ws",
				Security:      "tls",
				SNI:           "ws.example.org",
				Fingerprint:   "chrome",
				ALPN:          []string{"h2", "http/1.1"},
				Host:          "cdn.example.org",
				Path:          "/tunnel?ed=2048",
				AllowInsecure: true,
				EnableUDP:     true,
			},
		},
		{
			name: "gRPC",
			host: "grpc.example.net",
			port: 443,
			cfg: profile.VLESSConfig{
				Network:     "grpc",
				Security:    "tls",
				SNI:         "grpc.example.net",
				ServiceName: "mygrpc",
				Mode:        "gun",
				EnableUDP:   true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			formatted, err := FormatURI(tc.name, tc.host, tc.port, uuid, tc.cfg)
			if err != nil {
				t.Fatalf("FormatURI error = %v", err)
			}
			parsed, err := ParseURI(formatted)
			if err != nil {
				t.Fatalf("ParseURI(%q) error = %v", formatted, err)
			}
			if parsed.Name != tc.name || parsed.Host != tc.host || parsed.Port != tc.port || parsed.UUID != uuid {
				t.Fatalf("round-trip mismatch: got %+v", parsed)
			}
			if parsed.Config.Network != tc.cfg.Network || parsed.Config.Security != tc.cfg.Security {
				t.Fatalf("round-trip network/security mismatch: got %+v, want %+v", parsed.Config, tc.cfg)
			}
			if parsed.Config.SNI != tc.cfg.SNI || parsed.Config.PublicKey != tc.cfg.PublicKey || parsed.Config.ShortID != tc.cfg.ShortID || parsed.Config.SpiderX != tc.cfg.SpiderX {
				t.Fatalf("round-trip reality/tls fields mismatch: got %+v, want %+v", parsed.Config, tc.cfg)
			}
			if parsed.Config.Host != tc.cfg.Host || parsed.Config.Path != tc.cfg.Path || parsed.Config.ServiceName != tc.cfg.ServiceName || parsed.Config.Mode != tc.cfg.Mode {
				t.Fatalf("round-trip transport fields mismatch: got %+v, want %+v", parsed.Config, tc.cfg)
			}
			if parsed.Config.AllowInsecure != tc.cfg.AllowInsecure {
				t.Fatalf("AllowInsecure mismatch: got %v, want %v", parsed.Config.AllowInsecure, tc.cfg.AllowInsecure)
			}
			if len(parsed.Config.ALPN) != len(tc.cfg.ALPN) {
				t.Fatalf("ALPN mismatch: got %v, want %v", parsed.Config.ALPN, tc.cfg.ALPN)
			}
		})
	}
}
