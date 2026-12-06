package vless

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/AlirezaDelkhahi/tunssh/internal/profile"
	"github.com/google/uuid"
	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	xcore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	_ "github.com/xtls/xray-core/main/distro/all"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

// ConnectConfig specifies the target VLESS endpoint, credentials, transport, and dial hooks.
type ConnectConfig struct {
	ProfileID string
	Host      string
	Port      int
	UUID      string
	VLESS     profile.VLESSConfig
	// DialHost, when non-empty, overrides Host as the outbound server dial address
	// while preserving Host as the fallback TLS SNI when VLESS.SNI is empty.
	DialHost    string
	DialTimeout time.Duration
	DialControl func(network, address string, c syscall.RawConn) error
	ProbeURL    string
	ProbeTarget string
}

// BuildXrayConfig validates cfg and compiles it into a silent-logging Xray-core config.
func BuildXrayConfig(cfg ConnectConfig) (*xcore.Config, error) {
	parsedUUID, err := uuid.Parse(strings.TrimSpace(cfg.UUID))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid UUID: %v", ErrInvalidConfig, err)
	}

	cleanHost := strings.TrimSpace(cfg.Host)
	if cleanHost == "" || strings.ContainsAny(cleanHost, " \t\r\n") {
		return nil, fmt.Errorf("%w: invalid host %q", ErrInvalidConfig, cfg.Host)
	}
	if cfg.Port < 1 || cfg.Port > maxPort {
		return nil, fmt.Errorf("%w: invalid port %d", ErrInvalidConfig, cfg.Port)
	}

	targetHost := cleanHost
	if cfg.DialHost != "" {
		if err := validateDialHost(cfg.DialHost); err != nil {
			return nil, err
		}
		targetHost = strings.TrimSpace(cfg.DialHost)
	}

	parsedAddr := xnet.ParseAddress(targetHost)
	if parsedAddr == nil {
		return nil, fmt.Errorf("%w: invalid target address %q", ErrInvalidConfig, targetHost)
	}

	vlessCfg, err := validateAndNormalizeVLESSConfig(cfg.VLESS)
	if err != nil {
		return nil, err
	}

	outboundSettings, err := json.Marshal(conf.VLessOutboundConfig{
		Address:    &conf.Address{Address: parsedAddr},
		Port:       uint16(cfg.Port),
		Id:         parsedUUID.String(),
		Encryption: "none",
		Flow:       vlessCfg.Flow,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: marshal outbound settings: %v", ErrInvalidConfig, err)
	}
	rawOutbound := json.RawMessage(outboundSettings)

	streamCfg, err := buildStreamConfig(cleanHost, vlessCfg)
	if err != nil {
		return nil, err
	}

	handshake := uint32(15)
	connIdle := uint32(300)
	uplinkOnly := uint32(5)
	downlinkOnly := uint32(30)
	confCfg := &conf.Config{
		LogConfig: &conf.LogConfig{
			AccessLog: "none",
			ErrorLog:  "none",
			LogLevel:  "none",
		},
		Policy: &conf.PolicyConfig{
			Levels: map[uint32]*conf.Policy{
				0: {
					Handshake:      &handshake,
					ConnectionIdle: &connIdle,
					UplinkOnly:     &uplinkOnly,
					DownlinkOnly:   &downlinkOnly,
				},
			},
		},
		OutboundConfigs: []conf.OutboundDetourConfig{
			{
				Protocol:      "vless",
				Tag:           "proxy",
				Settings:      &rawOutbound,
				StreamSetting: streamCfg,
			},
		},
	}

	coreCfg, err := confCfg.Build()
	if err != nil {
		return nil, fmt.Errorf("%w: build xray config: %v", ErrInvalidConfig, err)
	}

	if vlessCfg.Security == "tls" && vlessCfg.AllowInsecure {
		if err := applyTLSAllowInsecure(coreCfg); err != nil {
			return nil, err
		}
	}

	return coreCfg, nil
}

func validateDialHost(dialHost string) error {
	if strings.IndexFunc(dialHost, unicode.IsSpace) >= 0 {
		return fmt.Errorf("%w: dial host must not contain whitespace", ErrInvalidConfig)
	}
	if _, err := netip.ParseAddr(dialHost); err == nil {
		return nil
	}
	if _, _, splitErr := net.SplitHostPort(dialHost); splitErr == nil {
		return fmt.Errorf("%w: dial host must not include a port", ErrInvalidConfig)
	}
	if strings.ContainsAny(dialHost, "[]") {
		return fmt.Errorf("%w: dial host must not contain brackets", ErrInvalidConfig)
	}
	return nil
}

func buildStreamConfig(logicalHost string, vlessCfg profile.VLESSConfig) (*conf.StreamConfig, error) {
	netProto := conf.TransportProtocol(vlessCfg.Network)
	streamCfg := &conf.StreamConfig{
		Network:  &netProto,
		Security: vlessCfg.Security,
	}

	switch vlessCfg.Network {
	case "tcp":
		streamCfg.TCPSettings = &conf.TCPConfig{}
	case "ws":
		streamCfg.WSSettings = &conf.WebSocketConfig{
			Host: vlessCfg.Host,
			Path: vlessCfg.Path,
		}
	case "grpc":
		streamCfg.GRPCSettings = &conf.GRPCConfig{
			Authority:   vlessCfg.Host,
			ServiceName: vlessCfg.ServiceName,
			MultiMode:   strings.EqualFold(vlessCfg.Mode, "multi"),
		}
	case "httpupgrade":
		streamCfg.HTTPUPGRADESettings = &conf.HttpUpgradeConfig{
			Host: vlessCfg.Host,
			Path: vlessCfg.Path,
		}
	case "xhttp":
		streamCfg.XHTTPSettings = &conf.SplitHTTPConfig{
			Host: vlessCfg.Host,
			Path: vlessCfg.Path,
			Mode: vlessCfg.Mode,
		}
	default:
		return nil, fmt.Errorf("%w: unsupported network %q", ErrInvalidConfig, vlessCfg.Network)
	}

	switch vlessCfg.Security {
	case "none":
	case "tls":
		sni := vlessCfg.SNI
		if sni == "" {
			sni = logicalHost
		}
		// Keep AllowInsecure=false during conf.Config.Build() due to Xray's 2026-06-01
		// builder removal check; applyTLSAllowInsecure patches the built protobuf afterward.
		tlsCfg := &conf.TLSConfig{
			ServerName:    sni,
			Fingerprint:   vlessCfg.Fingerprint,
			AllowInsecure: false,
		}
		if len(vlessCfg.ALPN) > 0 {
			alpn := conf.StringList(vlessCfg.ALPN)
			tlsCfg.ALPN = &alpn
		}
		streamCfg.TLSSettings = tlsCfg
	case "reality":
		fp := vlessCfg.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		spx := vlessCfg.SpiderX
		if spx == "" {
			spx = "/"
		}
		streamCfg.REALITYSettings = &conf.REALITYConfig{
			Fingerprint: fp,
			ServerName:  vlessCfg.SNI,
			PublicKey:   vlessCfg.PublicKey,
			ShortId:     vlessCfg.ShortID,
			SpiderX:     spx,
		}
	default:
		return nil, fmt.Errorf("%w: unsupported security %q", ErrInvalidConfig, vlessCfg.Security)
	}

	return streamCfg, nil
}

func applyTLSAllowInsecure(coreCfg *xcore.Config) error {
	if coreCfg == nil || len(coreCfg.Outbound) == 0 || coreCfg.Outbound[0].SenderSettings == nil {
		return fmt.Errorf("%w: missing outbound sender settings for TLS AllowInsecure", ErrInvalidConfig)
	}

	senderMsg, err := coreCfg.Outbound[0].SenderSettings.GetInstance()
	if err != nil {
		return fmt.Errorf("%w: decode sender settings: %v", ErrInvalidConfig, err)
	}
	senderCfg, ok := senderMsg.(*proxyman.SenderConfig)
	if !ok || senderCfg.StreamSettings == nil {
		return fmt.Errorf("%w: unexpected sender settings type %T", ErrInvalidConfig, senderMsg)
	}

	patched := false
	for i, secMsg := range senderCfg.StreamSettings.SecuritySettings {
		msg, err := secMsg.GetInstance()
		if err != nil {
			continue
		}
		tlsCfg, ok := msg.(*xtls.Config)
		if !ok {
			continue
		}
		tlsCfg.AllowInsecure = true
		senderCfg.StreamSettings.SecuritySettings[i] = serial.ToTypedMessage(tlsCfg)
		patched = true
	}
	if !patched {
		return fmt.Errorf("%w: TLS config not found in built stream settings", ErrInvalidConfig)
	}

	coreCfg.Outbound[0].SenderSettings = serial.ToTypedMessage(senderCfg)
	return nil
}
