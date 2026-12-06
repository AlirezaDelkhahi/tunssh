// Package vless implements Xray-core VLESS URI parsing/formatting,
// configuration building, error mapping, and tunnel lifecycle management.
package vless

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/AlirezaDelkhahi/tunssh/internal/profile"
	"github.com/google/uuid"
)

const (
	realityPublicKeyLen = 32
	maxRealityShortID   = 16
	maxPort             = 65535
)

// ErrInvalidConfig indicates invalid VLESS URI syntax or configuration fields.
var ErrInvalidConfig = errors.New("vless: invalid config")

// ParsedURI holds the parsed server endpoint, UUID, display name, and VLESS parameters.
type ParsedURI struct {
	Name   string
	Host   string
	Port   int
	UUID   string
	Config profile.VLESSConfig
}

// ParseURI parses and validates a standard vless://<uuid>@<host>:<port>?<params>#<name> URI.
func ParseURI(raw string) (ParsedURI, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ParsedURI{}, fmt.Errorf("%w: empty vless URI", ErrInvalidConfig)
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return ParsedURI{}, fmt.Errorf("%w: malformed vless URI: %v", ErrInvalidConfig, err)
	}
	if !strings.EqualFold(u.Scheme, "vless") {
		return ParsedURI{}, fmt.Errorf("%w: unsupported scheme %q", ErrInvalidConfig, u.Scheme)
	}

	if u.User == nil || strings.TrimSpace(u.User.Username()) == "" {
		return ParsedURI{}, fmt.Errorf("%w: missing UUID", ErrInvalidConfig)
	}
	parsedUUID, err := uuid.Parse(strings.TrimSpace(u.User.Username()))
	if err != nil {
		return ParsedURI{}, fmt.Errorf("%w: invalid UUID: %v", ErrInvalidConfig, err)
	}

	host := strings.TrimSpace(u.Hostname())
	if host == "" || strings.ContainsAny(host, " \t\r\n") {
		return ParsedURI{}, fmt.Errorf("%w: invalid host %q", ErrInvalidConfig, u.Hostname())
	}

	portStr := strings.TrimSpace(u.Port())
	if portStr == "" {
		return ParsedURI{}, fmt.Errorf("%w: missing port", ErrInvalidConfig)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > maxPort {
		return ParsedURI{}, fmt.Errorf("%w: invalid port %q", ErrInvalidConfig, portStr)
	}

	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return ParsedURI{}, fmt.Errorf("%w: invalid query parameters: %v", ErrInvalidConfig, err)
	}

	allowInsecureRaw := queryParam(q, "allowInsecure", "allowinsecure", "allow_insecure")
	allowInsecure := allowInsecureRaw == "1" || strings.EqualFold(allowInsecureRaw, "true")

	cfg := profile.VLESSConfig{
		Encryption:    queryParam(q, "encryption"),
		Flow:          queryParam(q, "flow"),
		Network:       queryParam(q, "type"),
		Security:      queryParam(q, "security"),
		SNI:           queryParam(q, "sni", "serverName"),
		Fingerprint:   queryParam(q, "fp", "fingerprint"),
		PublicKey:     queryParam(q, "pbk", "publicKey"),
		ShortID:       queryParam(q, "sid", "shortId"),
		SpiderX:       queryParam(q, "spx", "spiderX"),
		ALPN:          splitTrimmedCSV(queryParam(q, "alpn")),
		Host:          queryParam(q, "host"),
		Path:          queryParam(q, "path"),
		ServiceName:   queryParam(q, "serviceName", "servicename", "service_name"),
		Mode:          queryParam(q, "mode"),
		AllowInsecure: allowInsecure,
		EnableUDP:     true,
	}

	normalizedCfg, err := validateAndNormalizeVLESSConfig(cfg)
	if err != nil {
		return ParsedURI{}, err
	}

	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = net.JoinHostPort(host, strconv.Itoa(port))
	}

	return ParsedURI{
		Name:   name,
		Host:   host,
		Port:   port,
		UUID:   parsedUUID.String(),
		Config: normalizedCfg,
	}, nil
}

// FormatURI formats a validated standard vless:// URI that round-trips cleanly with ParseURI.
func FormatURI(name, host string, port int, uuidStr string, cfg profile.VLESSConfig) (string, error) {
	parsedUUID, err := uuid.Parse(strings.TrimSpace(uuidStr))
	if err != nil {
		return "", fmt.Errorf("%w: invalid UUID: %v", ErrInvalidConfig, err)
	}
	cleanHost := strings.TrimSpace(host)
	if cleanHost == "" || strings.ContainsAny(cleanHost, " \t\r\n") {
		return "", fmt.Errorf("%w: invalid host %q", ErrInvalidConfig, host)
	}
	if port < 1 || port > maxPort {
		return "", fmt.Errorf("%w: invalid port %d", ErrInvalidConfig, port)
	}

	normalizedCfg, err := validateAndNormalizeVLESSConfig(cfg)
	if err != nil {
		return "", err
	}

	q := url.Values{}
	q.Set("encryption", normalizedCfg.Encryption)
	q.Set("type", normalizedCfg.Network)
	q.Set("security", normalizedCfg.Security)

	setIfNonEmpty(q, "flow", normalizedCfg.Flow)
	setIfNonEmpty(q, "sni", normalizedCfg.SNI)
	setIfNonEmpty(q, "fp", normalizedCfg.Fingerprint)
	setIfNonEmpty(q, "pbk", normalizedCfg.PublicKey)
	setIfNonEmpty(q, "sid", normalizedCfg.ShortID)
	setIfNonEmpty(q, "spx", normalizedCfg.SpiderX)
	if len(normalizedCfg.ALPN) > 0 {
		q.Set("alpn", strings.Join(normalizedCfg.ALPN, ","))
	}
	setIfNonEmpty(q, "host", normalizedCfg.Host)
	setIfNonEmpty(q, "path", normalizedCfg.Path)
	setIfNonEmpty(q, "serviceName", normalizedCfg.ServiceName)
	setIfNonEmpty(q, "mode", normalizedCfg.Mode)
	if normalizedCfg.AllowInsecure {
		q.Set("allowInsecure", "1")
	}

	u := url.URL{
		Scheme:   "vless",
		User:     url.User(parsedUUID.String()),
		Host:     net.JoinHostPort(cleanHost, strconv.Itoa(port)),
		RawQuery: q.Encode(),
		Fragment: strings.TrimSpace(name),
	}
	return u.String(), nil
}

func validateAndNormalizeVLESSConfig(in profile.VLESSConfig) (profile.VLESSConfig, error) {
	v := in
	v.Flow = strings.ToLower(strings.TrimSpace(v.Flow))
	v.Encryption = strings.ToLower(strings.TrimSpace(v.Encryption))
	v.Network = strings.ToLower(strings.TrimSpace(v.Network))
	v.Security = strings.ToLower(strings.TrimSpace(v.Security))
	v.SNI = strings.TrimSpace(v.SNI)
	v.Fingerprint = strings.ToLower(strings.TrimSpace(v.Fingerprint))
	v.PublicKey = strings.TrimSpace(v.PublicKey)
	v.ShortID = strings.TrimSpace(v.ShortID)
	v.SpiderX = strings.TrimSpace(v.SpiderX)
	v.Host = strings.TrimSpace(v.Host)
	v.Path = strings.TrimSpace(v.Path)
	v.ServiceName = strings.TrimSpace(v.ServiceName)
	v.Mode = strings.TrimSpace(v.Mode)
	v.ALPN = normalizeALPN(v.ALPN)

	if v.Network == "" || v.Network == "raw" {
		v.Network = "tcp"
	}
	switch v.Network {
	case "tcp", "ws", "grpc", "httpupgrade", "xhttp":
	default:
		return profile.VLESSConfig{}, fmt.Errorf("%w: unsupported vless network %q", ErrInvalidConfig, v.Network)
	}

	if v.Security == "" {
		v.Security = "none"
	}
	switch v.Security {
	case "reality", "tls", "none":
	default:
		return profile.VLESSConfig{}, fmt.Errorf("%w: unsupported vless security %q", ErrInvalidConfig, v.Security)
	}

	if v.Security == "reality" {
		switch v.Network {
		case "tcp", "grpc", "xhttp":
		default:
			return profile.VLESSConfig{}, fmt.Errorf("%w: vless reality does not support network %q", ErrInvalidConfig, v.Network)
		}
	}

	if v.Encryption == "" {
		v.Encryption = "none"
	}
	if v.Encryption != "none" {
		return profile.VLESSConfig{}, fmt.Errorf("%w: unsupported vless encryption %q", ErrInvalidConfig, v.Encryption)
	}

	switch v.Flow {
	case "":
	case "xtls-rprx-vision":
		if (v.Security != "reality" && v.Security != "tls") || v.Network != "tcp" {
			return profile.VLESSConfig{}, fmt.Errorf("%w: flow %q requires tcp network with tls or reality security", ErrInvalidConfig, v.Flow)
		}
	default:
		return profile.VLESSConfig{}, fmt.Errorf("%w: unsupported vless flow %q", ErrInvalidConfig, v.Flow)
	}

	if v.Security == "reality" {
		if v.SNI == "" {
			return profile.VLESSConfig{}, fmt.Errorf("%w: vless reality requires sni", ErrInvalidConfig)
		}
		pbk, err := normalizeRealityPublicKey(v.PublicKey)
		if err != nil {
			return profile.VLESSConfig{}, err
		}
		v.PublicKey = pbk

		v.ShortID = strings.ToLower(v.ShortID)
		if v.ShortID != "" {
			if len(v.ShortID) > maxRealityShortID || len(v.ShortID)%2 != 0 {
				return profile.VLESSConfig{}, fmt.Errorf("%w: invalid reality short_id length", ErrInvalidConfig)
			}
			if _, err := hex.DecodeString(v.ShortID); err != nil {
				return profile.VLESSConfig{}, fmt.Errorf("%w: invalid reality short_id hex: %v", ErrInvalidConfig, err)
			}
		}

		if v.SpiderX != "" && !strings.HasPrefix(v.SpiderX, "/") {
			return profile.VLESSConfig{}, fmt.Errorf("%w: reality spider_x must start with '/'", ErrInvalidConfig)
		}
	}

	return v, nil
}

func normalizeRealityPublicKey(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("%w: vless reality requires public_key", ErrInvalidConfig)
	}
	encodings := []*base64.Encoding{
		base64.RawURLEncoding.Strict(),
		base64.URLEncoding.Strict(),
		base64.RawStdEncoding.Strict(),
		base64.StdEncoding.Strict(),
	}
	for _, enc := range encodings {
		decoded, err := enc.DecodeString(raw)
		if err == nil {
			if len(decoded) != realityPublicKeyLen {
				return "", fmt.Errorf("%w: reality public_key decoded to %d bytes, want %d", ErrInvalidConfig, len(decoded), realityPublicKeyLen)
			}
			return base64.RawURLEncoding.EncodeToString(decoded), nil
		}
	}
	return "", fmt.Errorf("%w: invalid reality public_key base64", ErrInvalidConfig)
}

func normalizeALPN(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, entry := range in {
		if trimmed := strings.TrimSpace(entry); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func splitTrimmedCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return normalizeALPN(strings.Split(raw, ","))
}

func queryParam(q url.Values, keys ...string) string {
	for _, k := range keys {
		if vals, ok := q[k]; ok && len(vals) > 0 {
			return strings.TrimSpace(vals[0])
		}
	}
	for _, want := range keys {
		for k, vals := range q {
			if strings.EqualFold(k, want) && len(vals) > 0 {
				return strings.TrimSpace(vals[0])
			}
		}
	}
	return ""
}

func setIfNonEmpty(q url.Values, key, val string) {
	if val != "" {
		q.Set(key, val)
	}
}
