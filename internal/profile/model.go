// Package profile implements profile metadata persistence and isolated secret storage.
package profile

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"
)

// Protocol selects the tunnel transport protocol for a profile.
type Protocol string

const (
	// ProtocolSSH tunnels traffic over an SSH server.
	ProtocolSSH Protocol = "ssh"
	// ProtocolVLESS tunnels traffic over an Xray-core VLESS outbound.
	ProtocolVLESS Protocol = "vless"
)

// AuthType selects the SSH user authentication strategy for a profile.
type AuthType string

const (
	// AuthPassword authenticates via SSH password and PAM keyboard-interactive methods.
	AuthPassword AuthType = "password"
	// AuthKey authenticates via an OpenSSH/PEM/PKCS#8 private key.
	AuthKey AuthType = "key"
)

// TunnelMode selects the desktop traffic interception mode for a profile.
type TunnelMode string

const (
	// ModeProxy uses unprivileged local SOCKS5/HTTP CONNECT system proxy mode (Milestone 1).
	ModeProxy TunnelMode = "proxy"
	// ModeTUN uses full-device split-tunnel TUN + embedded DNS mode (Milestone 2).
	ModeTUN TunnelMode = "tun"
)

var (
	// ErrProfileNotFound is returned when a requested profile ID does not exist.
	ErrProfileNotFound = errors.New("profile: profile not found")
	// ErrInvalidProfile is returned when profile metadata fails validation.
	ErrInvalidProfile = errors.New("profile: invalid profile")
	// ErrVaultLocked is returned when accessing an EncryptedFileSecretStore before Unlock.
	ErrVaultLocked = errors.New("profile: secret vault is locked")
	// ErrInvalidVaultPassphrase is returned when unlocking the encrypted secret vault fails.
	ErrInvalidVaultPassphrase = errors.New("profile: invalid vault passphrase")
)

// HostKeyPin stores a TOFU-pinned SSH server host-key algorithm and SHA-256 fingerprint.
type HostKeyPin struct {
	Algorithm string `json:"algorithm"`
	SHA256    string `json:"sha256"`
}

// VLESSConfig holds non-secret Xray-core VLESS transport and security parameters.
type VLESSConfig struct {
	Flow          string   `json:"flow,omitempty"`
	Encryption    string   `json:"encryption,omitempty"`
	Network       string   `json:"network"`
	Security      string   `json:"security"`
	SNI           string   `json:"sni,omitempty"`
	Fingerprint   string   `json:"fingerprint,omitempty"`
	PublicKey     string   `json:"public_key,omitempty"`
	ShortID       string   `json:"short_id,omitempty"`
	SpiderX       string   `json:"spider_x,omitempty"`
	ALPN          []string `json:"alpn,omitempty"`
	Host          string   `json:"host,omitempty"`
	Path          string   `json:"path,omitempty"`
	ServiceName   string   `json:"service_name,omitempty"`
	Mode          string   `json:"mode,omitempty"`
	AllowInsecure bool     `json:"allow_insecure,omitempty"`
	EnableUDP     bool     `json:"enable_udp"`
}

// Clone returns a deep copy of VLESSConfig, or nil if the receiver is nil.
func (c *VLESSConfig) Clone() *VLESSConfig {
	if c == nil {
		return nil
	}
	cp := *c
	if c.ALPN != nil {
		cp.ALPN = slices.Clone(c.ALPN)
	}
	return &cp
}

// Profile holds non-secret tunnel metadata persisted in profiles.json.
// Passwords, private keys, key passphrases, and VLESS UUIDs are never stored on Profile.
type Profile struct {
	ID            string       `json:"id"`
	Name          string       `json:"name"`
	Host          string       `json:"host"`
	Port          int          `json:"port"`
	Protocol      Protocol     `json:"protocol,omitempty"`
	Username      string       `json:"username"`
	AuthType      AuthType     `json:"auth_type"`
	PinnedHostKey *HostKeyPin  `json:"pinned_host_key,omitempty"`
	VLESS         *VLESSConfig `json:"vless,omitempty"`
	BypassIranLAN bool         `json:"bypass_iran_lan"`
	PreferredMode TunnelMode   `json:"preferred_mode"`
	CreatedAt     time.Time    `json:"created_at"`
	UpdatedAt     time.Time    `json:"updated_at"`
}

// EffectiveProtocol returns the profile's protocol, defaulting to ProtocolSSH for legacy profiles.
func (p Profile) EffectiveProtocol() Protocol {
	if p.Protocol == "" {
		return ProtocolSSH
	}
	return p.Protocol
}

// Clone returns a deep copy of Profile so callers cannot mutate internal store state.
func (p Profile) Clone() Profile {
	if p.PinnedHostKey != nil {
		pin := *p.PinnedHostKey
		p.PinnedHostKey = &pin
	}
	if p.VLESS != nil {
		p.VLESS = p.VLESS.Clone()
	}
	return p
}

// ProfileSecrets holds sensitive authentication credentials managed exclusively by SecretStore.
type ProfileSecrets struct {
	Password      string `json:"password,omitempty"`
	PrivateKey    string `json:"private_key,omitempty"`
	KeyPassphrase string `json:"key_passphrase,omitempty"`
	VLESSUUID     string `json:"vless_uuid,omitempty"`
}

// ProfileStore persists non-secret Profile metadata.
type ProfileStore interface {
	List(ctx context.Context) ([]Profile, error)
	Get(ctx context.Context, id string) (Profile, error)
	Save(ctx context.Context, p Profile) (Profile, error)
	Delete(ctx context.Context, id string) error
}

// SecretStore abstracts OS Keyring and Argon2id/AES-256-GCM encrypted file fallback.
type SecretStore interface {
	BackendName() string // "keyring" | "encrypted-file"
	IsLocked() bool
	Unlock(passphrase string) error
	Get(ctx context.Context, profileID string) (ProfileSecrets, error)
	Put(ctx context.Context, profileID string, secrets ProfileSecrets) error
	Delete(ctx context.Context, profileID string) error
}

// NewUUID generates a random RFC 4122 version 4 UUID string using crypto/rand.
func NewUUID() (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", fmt.Errorf("profile: generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
