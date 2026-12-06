package vless

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
)

// Exact actionable error codes returned by MapError.
const (
	ERR_VLESS_CONFIG        = "ERR_VLESS_CONFIG"
	ERR_REALITY_HANDSHAKE   = "ERR_REALITY_HANDSHAKE"
	ERR_VLESS_AUTH          = "ERR_VLESS_AUTH"
	ERR_CONN_REFUSED        = "ERR_CONN_REFUSED"
	ERR_TIMEOUT             = "ERR_TIMEOUT"
	ERR_DPI_RESET           = "ERR_DPI_RESET"
	ERR_NETWORK_UNREACHABLE = "ERR_NETWORK_UNREACHABLE"
	ERR_VLESS_DISCONNECTED  = "ERR_VLESS_DISCONNECTED"
)

var (
	// ErrNotConnected indicates no active VLESS session is currently available.
	ErrNotConnected = errors.New("vless: not connected")
	// ErrVLESSAuth indicates the server rejected the VLESS user UUID or protocol header.
	ErrVLESSAuth = errors.New("vless: authentication rejected")
	// ErrUDP443Blocked indicates UDP/443 (QUIC) is rejected when xtls-rprx-vision flow is active.
	ErrUDP443Blocked = errors.New("vless: UDP/443 blocked for xtls-rprx-vision")
)

// MappedError wraps a raw VLESS or transport failure with a stable error code,
// user-facing message, actionable hint, and retryability policy.
type MappedError struct {
	Code       string
	Message    string
	ActionHint string
	Retryable  bool
	Cause      error
}

// Error implements the error interface without exposing sensitive credentials.
func (e *MappedError) Error() string {
	if e == nil {
		return ""
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: %s (%v)", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Unwrap returns the underlying cause for errors.Is and errors.As matching.
func (e *MappedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// IsRetryable reports whether retrying the operation is likely to succeed.
func (e *MappedError) IsRetryable() bool {
	return e != nil && e.Retryable
}

// MapError classifies raw Xray-core, TLS/Reality, VLESS, or socket errors into a MappedError.
func MapError(err error) *MappedError {
	if err == nil {
		return nil
	}

	var existing *MappedError
	if errors.As(err, &existing) {
		return existing
	}

	if errors.Is(err, ErrInvalidConfig) {
		return &MappedError{
			Code:       ERR_VLESS_CONFIG,
			Message:    "Invalid VLESS configuration.",
			ActionHint: "Check server address, port, UUID, and Reality/TLS parameters in the profile.",
			Retryable:  false,
			Cause:      err,
		}
	}

	if errors.Is(err, ErrNotConnected) {
		return &MappedError{
			Code:       ERR_VLESS_DISCONNECTED,
			Message:    "VLESS tunnel is not connected.",
			ActionHint: "Connect the VLESS profile before sending traffic.",
			Retryable:  true,
			Cause:      err,
		}
	}

	if isConnRefusedError(err) {
		return &MappedError{
			Code:       ERR_CONN_REFUSED,
			Message:    "VLESS server refused the connection.",
			ActionHint: "Verify Xray/sing-box is listening on the configured port and allowed by the server firewall.",
			Retryable:  true,
			Cause:      err,
		}
	}

	if isTimeoutError(err) {
		return &MappedError{
			Code:       ERR_TIMEOUT,
			Message:    "Connection to VLESS server timed out.",
			ActionHint: "Check network connectivity, server firewall, or try another port/transport.",
			Retryable:  true,
			Cause:      err,
		}
	}

	if isVLESSAuthError(err) {
		return &MappedError{
			Code:       ERR_VLESS_AUTH,
			Message:    "VLESS authentication failed or server rejected the UUID.",
			ActionHint: "Verify the VLESS UUID, flow, and encryption settings match the server configuration.",
			Retryable:  false,
			Cause:      err,
		}
	}

	if isRealityOrTLSError(err) {
		return &MappedError{
			Code:       ERR_REALITY_HANDSHAKE,
			Message:    "TLS or Reality handshake verification failed.",
			ActionHint: "Verify SNI, Reality public key, short ID, uTLS fingerprint, or certificate trust settings.",
			Retryable:  false,
			Cause:      err,
		}
	}

	if isResetOrEOFError(err) {
		return &MappedError{
			Code:       ERR_DPI_RESET,
			Message:    "Connection was reset during VLESS handshake or probe.",
			ActionHint: "Connection was closed or reset mid-handshake (possible ISP DPI interference or server rejection). Verify Reality/TLS settings or switch port.",
			Retryable:  true,
			Cause:      err,
		}
	}

	if isNetworkUnreachableError(err) {
		return &MappedError{
			Code:       ERR_NETWORK_UNREACHABLE,
			Message:    "Network or server address is unreachable.",
			ActionHint: "Check your internet connection, DNS resolution, and server host.",
			Retryable:  true,
			Cause:      err,
		}
	}

	return &MappedError{
		Code:       ERR_NETWORK_UNREACHABLE,
		Message:    "VLESS network connection failed.",
		ActionHint: "Check your internet connectivity and server configuration, then try again.",
		Retryable:  true,
		Cause:      err,
	}
}

func isConnRefusedError(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "connection refused") || strings.Contains(lower, "actively refused")
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "i/o timeout") || strings.Contains(lower, "timed out") || strings.Contains(lower, "context deadline exceeded")
}

func isVLESSAuthError(err error) bool {
	if errors.Is(err, ErrVLESSAuth) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "failed to decode response header") ||
		strings.Contains(lower, "invalid response version") ||
		strings.Contains(lower, "nice try baby") ||
		strings.Contains(lower, "failed to parse id") ||
		strings.Contains(lower, "invalid user") ||
		strings.Contains(lower, "xtls rejected")
}

func isRealityOrTLSError(err error) bool {
	var certInvalid x509.CertificateInvalidError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var recErr tls.RecordHeaderError
	if errors.As(err, &certInvalid) || errors.As(err, &unknownAuth) || errors.As(err, &hostErr) || errors.As(err, &recErr) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "reality:") ||
		strings.Contains(lower, "fingerprint") ||
		strings.Contains(lower, "x509:") ||
		strings.Contains(lower, "tls:") ||
		strings.Contains(lower, "remote error: tls") ||
		strings.Contains(lower, "tls handshake")
}

func isResetOrEOFError(err error) bool {
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "connection reset") ||
		strings.Contains(lower, "broken pipe") ||
		strings.Contains(lower, "unexpected eof") ||
		strings.HasSuffix(lower, ": eof") ||
		lower == "eof"
}

func isNetworkUnreachableError(err error) bool {
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "network is unreachable") ||
		strings.Contains(lower, "no route to host") ||
		strings.Contains(lower, "no such host") ||
		strings.Contains(lower, "failed to find an available destination")
}
