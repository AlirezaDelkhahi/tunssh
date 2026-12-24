package mobile

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"github.com/AlirezaDelkhahi/tunssh/internal/crypto"
	"github.com/AlirezaDelkhahi/tunssh/internal/profile"
	"github.com/AlirezaDelkhahi/tunssh/internal/splitroute"
	"github.com/AlirezaDelkhahi/tunssh/internal/vless"
)

// InspectShareLink inspects an sshtun://v1/ or vless:// share link without decrypting
// its payload and returns a JSON-encoded share-link metadata object.
func InspectShareLink(link string) (string, error) {
	trimmed := strings.TrimSpace(link)
	if strings.HasPrefix(strings.ToLower(trimmed), "vless://") {
		parsed, err := vless.ParseURI(trimmed)
		if err != nil {
			return "", err
		}
		dto := shareLinkMetaDTO{
			Version:  1,
			Mode:     "plain",
			Protocol: string(profile.ProtocolVLESS),
			Name:     parsed.Name,
			Host:     parsed.Host,
			Port:     parsed.Port,
		}
		b, err := json.Marshal(dto)
		if err != nil {
			return "", fmt.Errorf("mobile: marshal share link metadata: %w", err)
		}
		return string(b), nil
	}

	meta, err := crypto.InspectShareLink(trimmed)
	if err != nil {
		return "", err
	}
	dto := shareLinkMetaDTO{
		Version:    meta.Version,
		Mode:       meta.Mode,
		HasHostKey: meta.HasHostKey,
		Protocol:   string(profile.ProtocolSSH),
	}
	b, err := json.Marshal(dto)
	if err != nil {
		return "", fmt.Errorf("mobile: marshal share link metadata: %w", err)
	}
	return string(b), nil
}

// DecodeShareLink parses, validates, and optionally decrypts an sshtun://v1/ or vless:// share link,
// returning a JSON-encoded share payload object with mode and protocol populated.
func DecodeShareLink(link, passphrase string, allowPlain bool) (string, error) {
	trimmed := strings.TrimSpace(link)
	if strings.HasPrefix(strings.ToLower(trimmed), "vless://") {
		if !allowPlain {
			return "", crypto.ErrPlainShareNotAllowed
		}
		parsed, err := vless.ParseURI(trimmed)
		if err != nil {
			return "", err
		}
		cfgCopy := parsed.Config
		dto := sharePayloadDTO{
			Protocol:  string(profile.ProtocolVLESS),
			Name:      parsed.Name,
			Host:      parsed.Host,
			Port:      parsed.Port,
			VLESSUUID: parsed.UUID,
			VLESS:     &cfgCopy,
			Mode:      "plain",
		}
		b, err := json.Marshal(dto)
		if err != nil {
			return "", fmt.Errorf("mobile: marshal share payload: %w", err)
		}
		return string(b), nil
	}

	payload, mode, err := crypto.DecodeShareLink(trimmed, crypto.DecodeOptions{
		Passphrase:       passphrase,
		AllowPlainImport: allowPlain,
	})
	if err != nil {
		return "", err
	}
	dto := sharePayloadDTO{
		Protocol:      string(profile.ProtocolSSH),
		Name:          payload.Name,
		Host:          payload.Host,
		Port:          payload.Port,
		User:          payload.User,
		AuthType:      payload.AuthType,
		Secret:        payload.Secret,
		KeyPassphrase: payload.KeyPassphrase,
		Mode:          mode,
	}
	if payload.HostKey != nil {
		dto.HostKey = &shareHostKeyDTO{
			Alg:    payload.HostKey.Alg,
			SHA256: payload.HostKey.SHA256,
		}
	}
	b, err := json.Marshal(dto)
	if err != nil {
		return "", fmt.Errorf("mobile: marshal share payload: %w", err)
	}
	return string(b), nil
}

// EncodeShareLink encodes a JSON share payload object into an sshtun://v1/ or vless:// share link.
// SSH links are encrypted with passphrase unless passphrase is empty and allowPlain is true.
// VLESS links are always plaintext vless:// URIs and require allowPlain to be true.
func EncodeShareLink(payloadJSON, passphrase string, allowPlain bool) (string, error) {
	var dto sharePayloadDTO
	if err := json.Unmarshal([]byte(payloadJSON), &dto); err != nil {
		return "", fmt.Errorf("mobile: invalid share payload JSON: %w", err)
	}
	proto := profile.Protocol(strings.ToLower(strings.TrimSpace(dto.Protocol)))
	if proto == profile.ProtocolVLESS {
		if !allowPlain {
			return "", crypto.ErrPlainShareNotAllowed
		}
		if dto.VLESS == nil {
			return "", fmt.Errorf("encode share link: missing vless configuration")
		}
		if strings.TrimSpace(dto.VLESSUUID) == "" {
			return "", fmt.Errorf("encode share link: missing vless_uuid")
		}
		return vless.FormatURI(dto.Name, dto.Host, dto.Port, dto.VLESSUUID, *dto.VLESS)
	}

	payload := crypto.SharePayload{
		Name:          dto.Name,
		Host:          dto.Host,
		Port:          dto.Port,
		User:          dto.User,
		AuthType:      dto.AuthType,
		Secret:        dto.Secret,
		KeyPassphrase: dto.KeyPassphrase,
	}
	if dto.HostKey != nil {
		payload.HostKey = &crypto.ShareHostKey{
			Alg:    dto.HostKey.Alg,
			SHA256: dto.HostKey.SHA256,
		}
	}

	if passphrase != "" {
		return crypto.EncodeEncryptedShareLink(payload, passphrase)
	}
	if allowPlain {
		return crypto.EncodePlainShareLink(payload, true)
	}
	return "", crypto.ErrPlainShareNotAllowed
}

// ParseVlessUri parses and validates a vless:// URI and returns a JSON-encoded profile DTO.
func ParseVlessUri(rawURI string) (string, error) {
	parsed, err := vless.ParseURI(rawURI)
	if err != nil {
		return "", err
	}
	dto := parsedVlessDTO{
		Name:      parsed.Name,
		Host:      parsed.Host,
		Port:      parsed.Port,
		VLESSUUID: parsed.UUID,
		VLESS:     parsed.Config,
	}
	b, err := json.Marshal(dto)
	if err != nil {
		return "", fmt.Errorf("mobile: marshal parsed VLESS URI: %w", err)
	}
	return string(b), nil
}

// BuildVpnPlan computes the Android VpnService.Builder interface, DNS, MTU, and split-route
// complement plan and returns it as a JSON-encoded VPN plan object.
func BuildVpnPlan(bypassIranLan bool, enableIPv6 bool, mtu int32) (string, error) {
	effectiveMTU := int(mtu)
	if effectiveMTU <= 0 {
		effectiveMTU = splitroute.TUNMTU
	}

	tun4, err := netip.ParsePrefix(splitroute.TUNIPv4CIDR)
	if err != nil {
		return "", fmt.Errorf("mobile: parse TUN IPv4 CIDR: %w", err)
	}

	includedV4 := splitroute.ComputeIncludedIPv4CIDRs(splitroute.ExcludedIPv4Prefixes(bypassIranLan))
	extraV6 := 0
	if enableIPv6 {
		extraV6 = 2
	}
	routes := make([]cidrRouteDTO, 0, len(includedV4)+extraV6)
	for _, p := range includedV4 {
		routes = append(routes, cidrRouteDTO{
			Address: p.Addr().String(),
			Prefix:  p.Bits(),
		})
	}

	plan := vpnPlanDTO{
		TunIPv4Addr:   tun4.Addr().String(),
		TunIPv4Prefix: tun4.Bits(),
		DNSIPv4:       splitroute.TUNDNSServer,
		MTU:           effectiveMTU,
		Routes:        routes,
	}

	if enableIPv6 {
		tun6, err := netip.ParsePrefix(splitroute.TUNIPv6CIDR)
		if err != nil {
			return "", fmt.Errorf("mobile: parse TUN IPv6 CIDR: %w", err)
		}
		plan.TunIPv6Addr = tun6.Addr().String()
		plan.TunIPv6Prefix = tun6.Bits()
		plan.DNSIPv6 = splitroute.TUNDNSServer6
		plan.Routes = append(plan.Routes,
			cidrRouteDTO{Address: "::", Prefix: 1},
			cidrRouteDTO{Address: "8000::", Prefix: 1},
		)
	}

	b, err := json.Marshal(plan)
	if err != nil {
		return "", fmt.Errorf("mobile: marshal VPN plan: %w", err)
	}
	return string(b), nil
}
