package vless

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/AlirezaDelkhahi/tunssh/internal/profile"
	xlog "github.com/xtls/xray-core/app/log"
	xpolicy "github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	xcore "github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
	xvless "github.com/xtls/xray-core/proxy/vless"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	xreality "github.com/xtls/xray-core/transport/internet/reality"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

func TestBuildXrayConfigCombosAndSilentLogging(t *testing.T) {
	pbk := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))
	validUUID := "11111111-2222-4333-8444-555555555555"

	combos := []struct {
		name         string
		cfg          ConnectConfig
		wantProto    string
		wantSecurity string
		check        func(t *testing.T, coreCfg *xcore.Config, sender *proxyman.SenderConfig, ob *vlessoutbound.Config)
	}{
		{
			name: "tcp_none",
			cfg: ConnectConfig{
				Host: "198.51.100.1",
				Port: 8080,
				UUID: validUUID,
				VLESS: profile.VLESSConfig{
					Network:  "tcp",
					Security: "none",
				},
			},
			wantProto:    "tcp",
			wantSecurity: "",
		},
		{
			name: "tcp_reality_vision_defaults",
			cfg: ConnectConfig{
				Host: "example.com",
				Port: 443,
				UUID: validUUID,
				VLESS: profile.VLESSConfig{
					Network:   "tcp",
					Security:  "reality",
					Flow:      "xtls-rprx-vision",
					SNI:       "www.microsoft.com",
					PublicKey: pbk,
					ShortID:   "0123",
				},
			},
			wantProto:    "tcp",
			wantSecurity: "xray.transport.internet.reality.Config",
			check: func(t *testing.T, _ *xcore.Config, sender *proxyman.SenderConfig, ob *vlessoutbound.Config) {
				t.Helper()
				msg, err := sender.StreamSettings.SecuritySettings[0].GetInstance()
				if err != nil {
					t.Fatalf("GetInstance(reality) error = %v", err)
				}
				rc, ok := msg.(*xreality.Config)
				if !ok {
					t.Fatalf("security msg type = %T, want *reality.Config", msg)
				}
				if rc.Fingerprint != "chrome" {
					t.Fatalf("Fingerprint = %q, want chrome default", rc.Fingerprint)
				}
				if rc.SpiderX != "/" {
					t.Fatalf("SpiderX = %q, want / default", rc.SpiderX)
				}
				if rc.ServerName != "www.microsoft.com" {
					t.Fatalf("ServerName = %q, want www.microsoft.com", rc.ServerName)
				}
				accMsg, err := ob.Vnext.User.Account.GetInstance()
				if err != nil {
					t.Fatalf("GetInstance(account) error = %v", err)
				}
				acc := accMsg.(*xvless.Account)
				if acc.Flow != "xtls-rprx-vision" {
					t.Fatalf("Account.Flow = %q, want xtls-rprx-vision", acc.Flow)
				}
			},
		},
		{
			name: "ws_tls_allowInsecure_dialHost_keeps_SNI",
			cfg: ConnectConfig{
				Host:     "edge.example.com",
				DialHost: "203.0.113.99",
				Port:     443,
				UUID:     validUUID,
				VLESS: profile.VLESSConfig{
					Network:       "ws",
					Security:      "tls",
					Host:          "ws.example.com",
					Path:          "/stream",
					ALPN:          []string{"http/1.1"},
					AllowInsecure: true,
				},
			},
			wantProto:    "websocket",
			wantSecurity: "xray.transport.internet.tls.Config",
			check: func(t *testing.T, _ *xcore.Config, sender *proxyman.SenderConfig, ob *vlessoutbound.Config) {
				t.Helper()
				if gotIP := ob.Vnext.Address.GetIp(); len(gotIP) == 0 || xnet.IPAddress(gotIP).String() != "203.0.113.99" {
					t.Fatalf("Vnext address = %v, want DialHost 203.0.113.99", ob.Vnext.Address)
				}
				msg, err := sender.StreamSettings.SecuritySettings[0].GetInstance()
				if err != nil {
					t.Fatalf("GetInstance(tls) error = %v", err)
				}
				tc, ok := msg.(*xtls.Config)
				if !ok {
					t.Fatalf("security msg type = %T, want *tls.Config", msg)
				}
				if tc.ServerName != "edge.example.com" {
					t.Fatalf("TLS ServerName = %q, want fallback Host edge.example.com", tc.ServerName)
				}
				if !tc.AllowInsecure {
					t.Fatal("TLS AllowInsecure = false, want true after 2026-06-01 workaround")
				}
			},
		},
		{
			name: "grpc_tls_explicit_sni_preserved_with_dialhost",
			cfg: ConnectConfig{
				Host:     "grpc.example.com",
				DialHost: "203.0.113.55",
				Port:     8443,
				UUID:     validUUID,
				VLESS: profile.VLESSConfig{
					Network:     "grpc",
					Security:    "tls",
					SNI:         "custom-sni.example.com",
					ServiceName: "svc",
					Mode:        "multi",
				},
			},
			wantProto:    "grpc",
			wantSecurity: "xray.transport.internet.tls.Config",
			check: func(t *testing.T, _ *xcore.Config, sender *proxyman.SenderConfig, _ *vlessoutbound.Config) {
				t.Helper()
				msg, err := sender.StreamSettings.SecuritySettings[0].GetInstance()
				if err != nil {
					t.Fatalf("GetInstance(tls) error = %v", err)
				}
				tc := msg.(*xtls.Config)
				if tc.ServerName != "custom-sni.example.com" {
					t.Fatalf("TLS ServerName = %q, want custom-sni.example.com", tc.ServerName)
				}
				if tc.AllowInsecure {
					t.Fatal("TLS AllowInsecure = true, want false")
				}
			},
		},
		{
			name: "httpupgrade_tls",
			cfg: ConnectConfig{
				Host: "hu.example.com",
				Port: 443,
				UUID: validUUID,
				VLESS: profile.VLESSConfig{
					Network:  "httpupgrade",
					Security: "tls",
					SNI:      "hu.example.com",
					Host:     "hu.example.com",
					Path:     "/hu",
				},
			},
			wantProto:    "httpupgrade",
			wantSecurity: "xray.transport.internet.tls.Config",
		},
		{
			name: "xhttp_reality",
			cfg: ConnectConfig{
				Host:     "xhttp.example.com",
				DialHost: "198.51.100.42",
				Port:     443,
				UUID:     validUUID,
				VLESS: profile.VLESSConfig{
					Network:   "xhttp",
					Security:  "reality",
					SNI:       "www.apple.com",
					PublicKey: pbk,
					Path:      "/xhttp",
					Mode:      "packet-up",
				},
			},
			wantProto:    "splithttp",
			wantSecurity: "xray.transport.internet.reality.Config",
			check: func(t *testing.T, _ *xcore.Config, sender *proxyman.SenderConfig, ob *vlessoutbound.Config) {
				t.Helper()
				if gotIP := ob.Vnext.Address.GetIp(); len(gotIP) == 0 || xnet.IPAddress(gotIP).String() != "198.51.100.42" {
					t.Fatalf("Vnext address = %v, want DialHost 198.51.100.42", ob.Vnext.Address)
				}
				msg, err := sender.StreamSettings.SecuritySettings[0].GetInstance()
				if err != nil {
					t.Fatalf("GetInstance(reality) error = %v", err)
				}
				rc := msg.(*xreality.Config)
				if rc.ServerName != "www.apple.com" {
					t.Fatalf("Reality ServerName = %q, want www.apple.com", rc.ServerName)
				}
			},
		},
	}

	for _, tc := range combos {
		t.Run(tc.name, func(t *testing.T) {
			coreCfg, err := BuildXrayConfig(tc.cfg)
			if err != nil {
				t.Fatalf("BuildXrayConfig error = %v", err)
			}
			if len(coreCfg.Outbound) != 1 {
				t.Fatalf("Outbound count = %d, want 1", len(coreCfg.Outbound))
			}
			if coreCfg.Outbound[0].Tag != "proxy" {
				t.Fatalf("Outbound tag = %q, want proxy", coreCfg.Outbound[0].Tag)
			}

			// Verify silent logging and explicit session policy timeouts.
			var logCfg *xlog.Config
			var policyCfg *xpolicy.Config
			for _, appMsg := range coreCfg.App {
				if msg, err := appMsg.GetInstance(); err == nil {
					if lc, ok := msg.(*xlog.Config); ok {
						logCfg = lc
					}
					if pc, ok := msg.(*xpolicy.Config); ok {
						policyCfg = pc
					}
				}
			}
			if logCfg == nil {
				t.Fatal("missing *log.Config in coreCfg.App")
			}
			if logCfg.AccessLogType != xlog.LogType_None || logCfg.ErrorLogType != xlog.LogType_None {
				t.Fatalf("logs not silenced: access=%v error=%v", logCfg.AccessLogType, logCfg.ErrorLogType)
			}
			if policyCfg == nil {
				t.Fatal("missing *policy.Config in coreCfg.App")
			}
			lvl0 := policyCfg.Level[0]
			if lvl0 == nil || lvl0.Timeout == nil {
				t.Fatal("missing Level 0 Timeout in *policy.Config")
			}
			if lvl0.Timeout.Handshake == nil || lvl0.Timeout.Handshake.Value != 15 {
				t.Fatalf("Handshake = %v, want 15", lvl0.Timeout.Handshake)
			}
			if lvl0.Timeout.ConnectionIdle == nil || lvl0.Timeout.ConnectionIdle.Value != 300 {
				t.Fatalf("ConnectionIdle = %v, want 300", lvl0.Timeout.ConnectionIdle)
			}
			if lvl0.Timeout.UplinkOnly == nil || lvl0.Timeout.UplinkOnly.Value != 5 {
				t.Fatalf("UplinkOnly = %v, want 5", lvl0.Timeout.UplinkOnly)
			}
			if lvl0.Timeout.DownlinkOnly == nil || lvl0.Timeout.DownlinkOnly.Value != 30 {
				t.Fatalf("DownlinkOnly = %v, want 30", lvl0.Timeout.DownlinkOnly)
			}

			senderMsg, err := coreCfg.Outbound[0].SenderSettings.GetInstance()
			if err != nil {
				t.Fatalf("GetInstance(SenderSettings) error = %v", err)
			}
			sender := senderMsg.(*proxyman.SenderConfig)
			if sender.StreamSettings.ProtocolName != tc.wantProto {
				t.Fatalf("ProtocolName = %q, want %q", sender.StreamSettings.ProtocolName, tc.wantProto)
			}
			if sender.StreamSettings.SecurityType != tc.wantSecurity {
				t.Fatalf("SecurityType = %q, want %q", sender.StreamSettings.SecurityType, tc.wantSecurity)
			}

			obMsg, err := coreCfg.Outbound[0].ProxySettings.GetInstance()
			if err != nil {
				t.Fatalf("GetInstance(ProxySettings) error = %v", err)
			}
			ob := obMsg.(*vlessoutbound.Config)

			if tc.check != nil {
				tc.check(t, coreCfg, sender, ob)
			}

			// Ensure core.New accepts the built config.
			inst, err := xcore.New(coreCfg)
			if err != nil {
				t.Fatalf("core.New error = %v", err)
			}
			_ = inst.Close()
		})
	}
}

func TestBuildXrayConfigErrors(t *testing.T) {
	t.Parallel()

	validUUID := "11111111-2222-4333-8444-555555555555"

	bad := []struct {
		name string
		cfg  ConnectConfig
	}{
		{
			name: "invalid_uuid",
			cfg:  ConnectConfig{Host: "1.2.3.4", Port: 443, UUID: "bad"},
		},
		{
			name: "empty_host",
			cfg:  ConnectConfig{Host: "", Port: 443, UUID: validUUID},
		},
		{
			name: "invalid_port",
			cfg:  ConnectConfig{Host: "1.2.3.4", Port: 70000, UUID: validUUID},
		},
		{
			name: "dialhost_with_port",
			cfg:  ConnectConfig{Host: "example.com", DialHost: "1.2.3.4:443", Port: 443, UUID: validUUID},
		},
		{
			name: "dialhost_with_whitespace",
			cfg:  ConnectConfig{Host: "example.com", DialHost: "1.2.3.4 ", Port: 443, UUID: validUUID},
		},
		{
			name: "invalid_reality",
			cfg: ConnectConfig{
				Host: "example.com",
				Port: 443,
				UUID: validUUID,
				VLESS: profile.VLESSConfig{
					Network:  "tcp",
					Security: "reality",
				},
			},
		},
	}

	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := BuildXrayConfig(tc.cfg); err == nil {
				t.Fatalf("BuildXrayConfig(%s) unexpectedly succeeded", tc.name)
			}
		})
	}
}
