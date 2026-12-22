package vless

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/AlirezaDelkhahi/tunssh/internal/profile"
	xbuf "github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	xcore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	xtransport "github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

func reserveFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startLocalProbeServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen probe server: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(conn)
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" || line == "\n" {
						break
					}
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startLocalTCPEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp echo: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startLocalUDPEchoServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String()
}

func generateSelfSignedCertPEM(t *testing.T, dnsName string) (certPEM, keyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certBlock := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBlock := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	return string(certBlock), string(keyBlock)
}

func startLoopbackVLESSServer(t *testing.T, uuidStr string, useTLS bool) int {
	t.Helper()
	return startLoopbackVLESSServerWithFlow(t, uuidStr, useTLS, "")
}

func startLoopbackVLESSServerWithFlow(t *testing.T, uuidStr string, useTLS bool, flow string) int {
	t.Helper()
	port := reserveFreeTCPPort(t)

	clientEntry := map[string]any{"id": uuidStr}
	if flow != "" {
		clientEntry["flow"] = flow
	}
	inboundSettings, err := json.Marshal(map[string]any{
		"clients":    []map[string]any{clientEntry},
		"decryption": "none",
	})
	if err != nil {
		t.Fatalf("marshal inbound settings: %v", err)
	}
	rawInboundSettings := json.RawMessage(inboundSettings)
	rawFreedom := json.RawMessage(`{}`)

	netProto := conf.TransportProtocol("tcp")
	streamCfg := &conf.StreamConfig{
		Network:  &netProto,
		Security: "none",
	}
	if useTLS {
		certPEM, keyPEM := generateSelfSignedCertPEM(t, "localhost")
		streamCfg.Security = "tls"
		streamCfg.TLSSettings = &conf.TLSConfig{
			Certs: []*conf.TLSCertConfig{
				{
					CertStr: strings.Split(strings.TrimSpace(certPEM), "\n"),
					KeyStr:  strings.Split(strings.TrimSpace(keyPEM), "\n"),
				},
			},
		}
	}

	serverConf := &conf.Config{
		LogConfig: &conf.LogConfig{
			AccessLog: "none",
			ErrorLog:  "none",
			LogLevel:  "none",
		},
		InboundConfigs: []conf.InboundDetourConfig{
			{
				Protocol:      "vless",
				Tag:           "vless-in",
				ListenOn:      &conf.Address{Address: xnet.ParseAddress("127.0.0.1")},
				PortList:      &conf.PortList{Range: []conf.PortRange{{From: uint32(port), To: uint32(port)}}},
				Settings:      &rawInboundSettings,
				StreamSetting: streamCfg,
			},
		},
		OutboundConfigs: []conf.OutboundDetourConfig{
			{
				Protocol: "freedom",
				Tag:      "direct",
				Settings: &rawFreedom,
			},
		},
	}

	coreCfg, err := serverConf.Build()
	if err != nil {
		t.Fatalf("build loopback server config: %v", err)
	}
	inst, err := xcore.New(coreCfg)
	if err != nil {
		t.Fatalf("core.New loopback server: %v", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		t.Fatalf("inst.Start loopback server: %v", err)
	}
	t.Cleanup(func() { _ = inst.Close() })
	return port
}

func TestClientLoopbackTCPEchoUDPEchoMeasureRTTAndCounters(t *testing.T) {
	validUUID := "11111111-2222-4333-8444-555555555555"
	vlessPort := startLoopbackVLESSServer(t, validUUID, false)
	probeAddr := startLocalProbeServer(t)
	tcpEchoAddr := startLocalTCPEchoServer(t)
	udpEchoAddr := startLocalUDPEchoServer(t)

	client := NewClient()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = client.Disconnect(ctx)
	})

	var states []ConnectionState
	var statesMu atomic.Value
	statesMu.Store([]ConnectionState(nil))
	unsub := client.Subscribe(func(snap Snapshot) {
		cur := statesMu.Load().([]ConnectionState)
		next := append(append([]ConnectionState(nil), cur...), snap.State)
		statesMu.Store(next)
	})
	defer unsub()

	var dialCtrlCalls atomic.Int32
	cfg := ConnectConfig{
		ProfileID:   "prof-1",
		Host:        "127.0.0.1",
		Port:        vlessPort,
		UUID:        validUUID,
		DialTimeout: 5 * time.Second,
		ProbeTarget: probeAddr,
		DialControl: func(network, address string, c syscall.RawConn) error {
			dialCtrlCalls.Add(1)
			return nil
		},
		VLESS: profile.VLESSConfig{
			Network:   "tcp",
			Security:  "none",
			EnableUDP: true,
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Connect(ctx, cfg); err != nil {
		t.Fatalf("Connect error = %v", err)
	}

	if dialCtrlCalls.Load() == 0 {
		t.Fatal("expected DialControl to be invoked during VLESS outbound dial")
	}

	snap := client.Snapshot()
	if snap.State != StateConnected {
		t.Fatalf("State = %q, want %q", snap.State, StateConnected)
	}
	if snap.ConnectedAt.IsZero() {
		t.Fatal("ConnectedAt is zero")
	}
	if snap.LastError != nil {
		t.Fatalf("LastError = %v, want nil", snap.LastError)
	}

	// TCP echo over VLESS DialContext.
	tcpConn, err := client.DialContext(ctx, "tcp", tcpEchoAddr)
	if err != nil {
		t.Fatalf("DialContext(tcp) error = %v", err)
	}
	payload := []byte("hello-vless-tcp-echo")
	if _, err := tcpConn.Write(payload); err != nil {
		_ = tcpConn.Close()
		t.Fatalf("tcpConn.Write error = %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(tcpConn, buf); err != nil {
		_ = tcpConn.Close()
		t.Fatalf("tcpConn.ReadFull error = %v", err)
	}
	_ = tcpConn.Close()
	if !bytes.Equal(buf, payload) {
		t.Fatalf("tcp echo = %q, want %q", buf, payload)
	}

	// UDP echo over VLESS DialUDP.
	pc, err := client.DialUDP(ctx, udpEchoAddr)
	if err != nil {
		t.Fatalf("DialUDP error = %v", err)
	}
	if pc.LocalAddr() == nil {
		_ = pc.Close()
		t.Fatal("pc.LocalAddr() is nil")
	}
	udpPayload := []byte("hello-vless-udp-echo")
	if _, err := pc.WriteTo(udpPayload, nil); err != nil {
		_ = pc.Close()
		t.Fatalf("pc.WriteTo error = %v", err)
	}
	udpBuf := make([]byte, 128)
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, raddr, err := pc.ReadFrom(udpBuf)
	_ = pc.Close()
	if err != nil {
		t.Fatalf("pc.ReadFrom error = %v", err)
	}
	if raddr == nil {
		t.Fatal("ReadFrom returned nil remote addr")
	}
	if !bytes.Equal(udpBuf[:n], udpPayload) {
		t.Fatalf("udp echo = %q, want %q", udpBuf[:n], udpPayload)
	}

	// Counters must reflect TCP + UDP traffic.
	snap = client.Snapshot()
	wantMin := uint64(len(payload) + len(udpPayload))
	if snap.RxBytes < wantMin || snap.TxBytes < wantMin {
		t.Fatalf("RxBytes=%d TxBytes=%d, want >= %d", snap.RxBytes, snap.TxBytes, wantMin)
	}

	// MeasureRTT.
	rtt, err := client.MeasureRTT(ctx)
	if err != nil {
		t.Fatalf("MeasureRTT error = %v", err)
	}
	if rtt <= 0 {
		t.Fatalf("MeasureRTT = %v, want > 0", rtt)
	}

	// Disconnect clears active session & DialControl.
	if err := client.Disconnect(ctx); err != nil {
		t.Fatalf("Disconnect error = %v", err)
	}
	if got := client.Snapshot().State; got != StateDisconnected {
		t.Fatalf("State after Disconnect = %q, want %q", got, StateDisconnected)
	}
	if activeDialCtrl.Load() != nil {
		t.Fatal("expected activeDialCtrl to be cleared after Disconnect")
	}
	if _, err := client.DialContext(ctx, "tcp", tcpEchoAddr); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("DialContext after Disconnect = %v, want ErrNotConnected", err)
	}
	if _, err := client.DialUDP(ctx, udpEchoAddr); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("DialUDP after Disconnect = %v, want ErrNotConnected", err)
	}
	if _, err := client.MeasureRTT(ctx); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("MeasureRTT after Disconnect = %v, want ErrNotConnected", err)
	}

	_ = states
	gotStates := statesMu.Load().([]ConnectionState)
	if len(gotStates) < 3 || gotStates[0] != StateConnecting || gotStates[1] != StateConnected || gotStates[len(gotStates)-1] != StateDisconnected {
		t.Fatalf("observed state sequence = %v, want connecting -> connected -> ... -> disconnected", gotStates)
	}
}

func TestClientLoopbackAllowInsecureTLS(t *testing.T) {
	validUUID := "11111111-2222-4333-8444-555555555555"
	vlessPort := startLoopbackVLESSServer(t, validUUID, true)
	probeAddr := startLocalProbeServer(t)
	tcpEchoAddr := startLocalTCPEchoServer(t)

	client := NewClient()
	t.Cleanup(func() {
		_ = client.Disconnect(context.Background())
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cfg := ConnectConfig{
		ProfileID:   "tls-insecure",
		Host:        "localhost",
		DialHost:    "127.0.0.1",
		Port:        vlessPort,
		UUID:        validUUID,
		DialTimeout: 5 * time.Second,
		ProbeTarget: probeAddr,
		VLESS: profile.VLESSConfig{
			Network:       "tcp",
			Security:      "tls",
			SNI:           "localhost",
			AllowInsecure: true,
			EnableUDP:     true,
		},
	}

	if err := client.Connect(ctx, cfg); err != nil {
		t.Fatalf("Connect with AllowInsecure=true failed: %v", err)
	}

	conn, err := client.DialContext(ctx, "tcp", tcpEchoAddr)
	if err != nil {
		t.Fatalf("DialContext error = %v", err)
	}
	defer conn.Close()
	msg := []byte("tls-allow-insecure-ok")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write error = %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull error = %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo = %q, want %q", got, msg)
	}
}

func TestClientConnectProbeFailureTransitionsToError(t *testing.T) {
	validUUID := "11111111-2222-4333-8444-555555555555"
	wrongUUID := "99999999-2222-4333-8444-555555555555"
	vlessPort := startLoopbackVLESSServer(t, validUUID, false)
	probeAddr := startLocalProbeServer(t)

	t.Run("rejected_uuid_probe_fails", func(t *testing.T) {
		client := NewClient()
		t.Cleanup(func() { _ = client.Disconnect(context.Background()) })

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		err := client.Connect(ctx, ConnectConfig{
			ProfileID:   "bad-uuid",
			Host:        "127.0.0.1",
			Port:        vlessPort,
			UUID:        wrongUUID,
			DialTimeout: 3 * time.Second,
			ProbeTarget: probeAddr,
			VLESS: profile.VLESSConfig{
				Network:  "tcp",
				Security: "none",
			},
		})
		if err == nil {
			t.Fatal("expected Connect to fail with wrong UUID")
		}
		var mapped *MappedError
		if !errors.As(err, &mapped) {
			t.Fatalf("expected *MappedError, got %T (%v)", err, err)
		}
		snap := client.Snapshot()
		if snap.State != StateError {
			t.Fatalf("State = %q, want %q", snap.State, StateError)
		}
		if snap.LastError == nil || snap.LastError.Code != mapped.Code {
			t.Fatalf("LastError = %v, want %v", snap.LastError, mapped)
		}
	})

	t.Run("connection_refused_clears_dial_control", func(t *testing.T) {
		closedPort := reserveFreeTCPPort(t)
		client := NewClient()
		t.Cleanup(func() { _ = client.Disconnect(context.Background()) })

		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()

		err := client.Connect(ctx, ConnectConfig{
			ProfileID:   "refused",
			Host:        "127.0.0.1",
			Port:        closedPort,
			UUID:        validUUID,
			DialTimeout: 5 * time.Second,
			ProbeTarget: fmt.Sprintf("127.0.0.1:%d", closedPort),
			DialControl: func(network, address string, c syscall.RawConn) error {
				return nil
			},
			VLESS: profile.VLESSConfig{
				Network:  "tcp",
				Security: "none",
			},
		})
		if err == nil {
			t.Fatal("expected Connect to fail on closed port")
		}
		var mapped *MappedError
		if !errors.As(err, &mapped) {
			t.Fatalf("expected *MappedError, got %T (%v)", err, err)
		}
		if mapped.Code != ERR_CONN_REFUSED {
			t.Fatalf("Code = %q, want %q (err=%v)", mapped.Code, ERR_CONN_REFUSED, err)
		}
		if activeDialCtrl.Load() != nil {
			t.Fatal("expected activeDialCtrl to be cleared on failed Connect")
		}
		if got := client.Snapshot().State; got != StateError {
			t.Fatalf("State = %q, want %q", got, StateError)
		}
	})
}

func TestDialUDPDomainRemoteAddrFallback(t *testing.T) {
	validUUID := "11111111-2222-4333-8444-555555555555"
	vlessPort := startLoopbackVLESSServer(t, validUUID, false)
	probeAddr := startLocalProbeServer(t)

	client := NewClient()
	t.Cleanup(func() { _ = client.Disconnect(context.Background()) })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := client.Connect(ctx, ConnectConfig{
		Host:        "127.0.0.1",
		Port:        vlessPort,
		UUID:        validUUID,
		DialTimeout: 3 * time.Second,
		ProbeTarget: probeAddr,
		VLESS: profile.VLESSConfig{
			Network:   "tcp",
			Security:  "none",
			EnableUDP: true,
		},
	})
	if err != nil {
		t.Fatalf("Connect error = %v", err)
	}

	pc, err := client.DialUDP(ctx, "dns.google:53")
	if err != nil {
		t.Fatalf("DialUDP(domain) error = %v", err)
	}
	defer pc.Close()

	if pc.LocalAddr() == nil {
		t.Fatal("LocalAddr() is nil")
	}
	vpc, ok := pc.(*vlessPacketConn)
	if !ok {
		t.Fatalf("PacketConn type = %T, want *vlessPacketConn", pc)
	}
	udpAddr, ok := vpc.remoteAddr.(*net.UDPAddr)
	if !ok || !udpAddr.IP.Equal(net.IPv4(198, 18, 0, 1)) || udpAddr.Port != 53 {
		t.Fatalf("domain fallback remoteAddr = %v, want 198.18.0.1:53", vpc.remoteAddr)
	}
}

func TestMapErrorAllCodes(t *testing.T) {
	t.Parallel()

	if got := MapError(nil); got != nil {
		t.Fatalf("MapError(nil) = %v, want nil", got)
	}

	cases := []struct {
		name      string
		err       error
		wantCode  string
		retryable bool
	}{
		{
			name:      "config",
			err:       fmt.Errorf("%w: bad field", ErrInvalidConfig),
			wantCode:  ERR_VLESS_CONFIG,
			retryable: false,
		},
		{
			name:      "disconnected",
			err:       ErrNotConnected,
			wantCode:  ERR_VLESS_DISCONNECTED,
			retryable: true,
		},
		{
			name:      "conn_refused",
			err:       syscall.ECONNREFUSED,
			wantCode:  ERR_CONN_REFUSED,
			retryable: true,
		},
		{
			name:      "timeout",
			err:       context.DeadlineExceeded,
			wantCode:  ERR_TIMEOUT,
			retryable: true,
		},
		{
			name:      "vless_auth",
			err:       errors.New("failed to decode response header: EOF"),
			wantCode:  ERR_VLESS_AUTH,
			retryable: false,
		},
		{
			name:      "reality_handshake",
			err:       errors.New("REALITY: processed invalid connection"),
			wantCode:  ERR_REALITY_HANDSHAKE,
			retryable: false,
		},
		{
			name:      "tls_x509",
			err:       x509.UnknownAuthorityError{},
			wantCode:  ERR_REALITY_HANDSHAKE,
			retryable: false,
		},
		{
			name:      "dpi_reset",
			err:       syscall.ECONNRESET,
			wantCode:  ERR_DPI_RESET,
			retryable: true,
		},
		{
			name:      "network_unreachable",
			err:       syscall.ENETUNREACH,
			wantCode:  ERR_NETWORK_UNREACHABLE,
			retryable: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mapped := MapError(tc.err)
			if mapped == nil {
				t.Fatal("MapError returned nil")
			}
			if mapped.Code != tc.wantCode {
				t.Fatalf("Code = %q, want %q", mapped.Code, tc.wantCode)
			}
			if mapped.IsRetryable() != tc.retryable {
				t.Fatalf("IsRetryable() = %v, want %v", mapped.IsRetryable(), tc.retryable)
			}
			if mapped.Error() == "" {
				t.Fatal("Error() returned empty string")
			}
			if !errors.Is(mapped, tc.err) {
				t.Fatalf("errors.Is(mapped, cause) = false")
			}
		})
	}
}

func TestDialControlGenerationSafety(t *testing.T) {
	t.Cleanup(func() {
		activeDialCtrl.Store(nil)
	})

	if err := setDialControl(100, func(network, address string, c syscall.RawConn) error { return nil }); err != nil {
		t.Fatalf("setDialControl(100) error = %v", err)
	}
	if err := setDialControl(200, func(network, address string, c syscall.RawConn) error { return nil }); err != nil {
		t.Fatalf("setDialControl(200) error = %v", err)
	}

	// Clearing stale session 100 must NOT clear session 200's controller.
	clearDialControl(100)
	cur := activeDialCtrl.Load()
	if cur == nil || cur.sessionID != 200 {
		t.Fatalf("activeDialCtrl after stale clear = %+v, want sessionID 200", cur)
	}

	clearDialControl(200)
	if activeDialCtrl.Load() != nil {
		t.Fatal("expected activeDialCtrl to be nil after clearing session 200")
	}
}

func TestBackgroundRTTLoopTransientFailureDoesNotDisconnect(t *testing.T) {
	validUUID := "11111111-2222-4333-8444-555555555555"
	vlessPort := startLoopbackVLESSServer(t, validUUID, false)

	client := NewClient()
	client.rttInterval = 25 * time.Millisecond

	var calls atomic.Int32
	client.probeFn = func(ctx context.Context, inst *xcore.Instance, cfg ConnectConfig) (time.Duration, error) {
		n := calls.Add(1)
		if n == 1 {
			return 5 * time.Millisecond, nil
		}
		return 0, errors.New("transient probe failure")
	}

	t.Cleanup(func() { _ = client.Disconnect(context.Background()) })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := client.Connect(ctx, ConnectConfig{
		Host:        "127.0.0.1",
		Port:        vlessPort,
		UUID:        validUUID,
		DialTimeout: 3 * time.Second,
		VLESS: profile.VLESSConfig{
			Network:  "tcp",
			Security: "none",
		},
	})
	if err != nil {
		t.Fatalf("Connect error = %v", err)
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	for calls.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if calls.Load() < 2 {
		t.Fatalf("expected background RTT probe to run at least once, got %d calls", calls.Load())
	}
	if got := client.Snapshot().State; got != StateConnected {
		t.Fatalf("State after transient background RTT failure = %q, want %q", got, StateConnected)
	}
}

func TestDialContextAndDialUDPSurviveCallerCtxCancel(t *testing.T) {
	validUUID := "11111111-2222-4333-8444-555555555555"
	vlessPort := startLoopbackVLESSServer(t, validUUID, false)
	probeAddr := startLocalProbeServer(t)
	tcpEchoAddr := startLocalTCPEchoServer(t)
	udpEchoAddr := startLocalUDPEchoServer(t)

	client := NewClient()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = client.Disconnect(ctx)
	})

	connCtx, connCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer connCancel()
	if err := client.Connect(connCtx, ConnectConfig{
		ProfileID:   "ctx-lifetime",
		Host:        "127.0.0.1",
		Port:        vlessPort,
		UUID:        validUUID,
		DialTimeout: 5 * time.Second,
		ProbeTarget: probeAddr,
		VLESS: profile.VLESSConfig{
			Network:   "tcp",
			Security:  "none",
			EnableUDP: true,
		},
	}); err != nil {
		t.Fatalf("Connect error = %v", err)
	}

	// Pre-canceled context must fail fast.
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, err := client.DialContext(canceledCtx, "tcp", tcpEchoAddr); !errors.Is(err, context.Canceled) {
		t.Fatalf("DialContext(canceledCtx) = %v, want context.Canceled", err)
	}
	if _, err := client.DialUDP(canceledCtx, udpEchoAddr); !errors.Is(err, context.Canceled) {
		t.Fatalf("DialUDP(canceledCtx) = %v, want context.Canceled", err)
	}

	// Cancel dialCtx immediately after DialContext returns; TCP stream must stay alive.
	tcpDialCtx, tcpDialCancel := context.WithCancel(context.Background())
	tcpConn, err := client.DialContext(tcpDialCtx, "tcp", tcpEchoAddr)
	tcpDialCancel()
	if err != nil {
		t.Fatalf("DialContext error = %v", err)
	}
	defer tcpConn.Close()

	for i := range 3 {
		msg := []byte(fmt.Sprintf("tcp-after-cancel-%d", i))
		if _, err := tcpConn.Write(msg); err != nil {
			t.Fatalf("tcpConn.Write(%d) after dialCancel error = %v", i, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(tcpConn, got); err != nil {
			t.Fatalf("tcpConn.ReadFull(%d) after dialCancel error = %v", i, err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("tcp echo(%d) = %q, want %q", i, got, msg)
		}
	}

	// Cancel dialCtx immediately after DialUDP returns; UDP flow must stay alive.
	udpDialCtx, udpDialCancel := context.WithCancel(context.Background())
	pc, err := client.DialUDP(udpDialCtx, udpEchoAddr)
	udpDialCancel()
	if err != nil {
		t.Fatalf("DialUDP error = %v", err)
	}
	defer pc.Close()

	buf := make([]byte, 128)
	for i := range 3 {
		msg := []byte(fmt.Sprintf("udp-after-cancel-%d", i))
		if _, err := pc.WriteTo(msg, nil); err != nil {
			t.Fatalf("pc.WriteTo(%d) after dialCancel error = %v", i, err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("pc.ReadFrom(%d) after dialCancel error = %v", i, err)
		}
		if !bytes.Equal(buf[:n], msg) {
			t.Fatalf("udp echo(%d) = %q, want %q", i, buf[:n], msg)
		}
	}

	// Disconnect must terminate live session connections cleanly.
	discCtx, discCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer discCancel()
	if err := client.Disconnect(discCtx); err != nil {
		t.Fatalf("Disconnect error = %v", err)
	}

	_ = pc.SetReadDeadline(time.Now().Add(1 * time.Second))
	if _, _, err := pc.ReadFrom(buf); err == nil {
		t.Fatal("expected pc.ReadFrom to fail after Disconnect")
	}
	if _, err := io.ReadFull(tcpConn, make([]byte, 1)); err == nil {
		t.Fatal("expected tcpConn.ReadFull to fail after Disconnect")
	}
}

func TestVLESSPacketConnDeadlines(t *testing.T) {
	validUUID := "11111111-2222-4333-8444-555555555555"
	vlessPort := startLoopbackVLESSServer(t, validUUID, false)
	probeAddr := startLocalProbeServer(t)
	udpEchoAddr := startLocalUDPEchoServer(t)

	client := NewClient()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = client.Disconnect(ctx)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Connect(ctx, ConnectConfig{
		ProfileID:   "udp-deadlines",
		Host:        "127.0.0.1",
		Port:        vlessPort,
		UUID:        validUUID,
		DialTimeout: 5 * time.Second,
		ProbeTarget: probeAddr,
		VLESS: profile.VLESSConfig{
			Network:   "tcp",
			Security:  "none",
			EnableUDP: true,
		},
	}); err != nil {
		t.Fatalf("Connect error = %v", err)
	}

	pc, err := client.DialUDP(ctx, udpEchoAddr)
	if err != nil {
		t.Fatalf("DialUDP error = %v", err)
	}
	defer pc.Close()

	// 1. Short read deadline with no reply must return os.ErrDeadlineExceeded promptly.
	buf := make([]byte, 128)
	start := time.Now()
	if err := pc.SetReadDeadline(start.Add(40 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline error = %v", err)
	}
	_, _, err = pc.ReadFrom(buf)
	elapsed := time.Since(start)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ReadFrom timeout err = %v, want os.ErrDeadlineExceeded", err)
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("ReadFrom timeout error does not satisfy net.Error.Timeout(): %v", err)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("ReadFrom timeout took %v, want < 500ms", elapsed)
	}

	// 2. Clearing read deadline must leave the underlying flow healthy.
	if err := pc.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("SetReadDeadline(zero) error = %v", err)
	}
	payload := []byte("alive-after-read-deadline")
	if _, err := pc.WriteTo(payload, nil); err != nil {
		t.Fatalf("WriteTo after read timeout error = %v", err)
	}
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom after clearing deadline error = %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("echo = %q, want %q", buf[:n], payload)
	}

	// 3. Expired write deadline must fail with os.ErrDeadlineExceeded, and clearing restores writes.
	if err := pc.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("SetWriteDeadline(past) error = %v", err)
	}
	if _, err := pc.WriteTo([]byte("should-timeout"), nil); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("WriteTo with past deadline = %v, want os.ErrDeadlineExceeded", err)
	}
	if err := pc.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatalf("SetWriteDeadline(zero) error = %v", err)
	}
	payload2 := []byte("alive-after-write-deadline")
	if _, err := pc.WriteTo(payload2, nil); err != nil {
		t.Fatalf("WriteTo after clearing write deadline error = %v", err)
	}
	n, _, err = pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom after write deadline test error = %v", err)
	}
	if !bytes.Equal(buf[:n], payload2) {
		t.Fatalf("echo2 = %q, want %q", buf[:n], payload2)
	}
}

func startLocalStreamingServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen streaming server: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(conn)
				req, err := br.ReadString('\n')
				if err != nil || req != "STREAM\n" {
					return
				}
				for _, chunk := range []string{"chunk-1\n", "chunk-2\n", "chunk-3\n"} {
					time.Sleep(50 * time.Millisecond)
					if _, err := io.WriteString(conn, chunk); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestVisionFastRejectsUDP443AndAllowsOtherUDP(t *testing.T) {
	t.Run("connect_with_vision_flow_blocks_udp443_without_dialing_xray", func(t *testing.T) {
		validUUID := "11111111-2222-4333-8444-555555555555"
		vlessPort := startLoopbackVLESSServerWithFlow(t, validUUID, true, "xtls-rprx-vision")
		probeAddr := startLocalProbeServer(t)

		client := NewClient()
		// Bypass TCP probe under -race: xray-core's xtls-rprx-vision TCP splice uses
		// uintptr arithmetic that triggers Go's -d=checkptr fatal error under -race.
		client.probeFn = func(context.Context, *xcore.Instance, ConnectConfig) (time.Duration, error) {
			return time.Millisecond, nil
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = client.Disconnect(ctx)
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		var dialCtrlCalls atomic.Int32
		if err := client.Connect(ctx, ConnectConfig{
			ProfileID:   "vision-udp443",
			Host:        "localhost",
			DialHost:    "127.0.0.1",
			Port:        vlessPort,
			UUID:        validUUID,
			DialTimeout: 5 * time.Second,
			ProbeTarget: probeAddr,
			DialControl: func(network, address string, c syscall.RawConn) error {
				dialCtrlCalls.Add(1)
				return nil
			},
			VLESS: profile.VLESSConfig{
				Network:       "tcp",
				Security:      "tls",
				Flow:          "xtls-rprx-vision",
				SNI:           "localhost",
				AllowInsecure: true,
				EnableUDP:     true,
			},
		}); err != nil {
			t.Fatalf("Connect(vision) error = %v", err)
		}

		callsBeforeBlocked := dialCtrlCalls.Load()

		// DialUDP and DialContext(udp/udp4/udp6) to port 443 must synchronously return
		// ErrUDP443Blocked without dialing Xray.
		if _, err := client.DialUDP(ctx, "1.1.1.1:443"); !errors.Is(err, ErrUDP443Blocked) {
			t.Fatalf("DialUDP(1.1.1.1:443) = %v, want ErrUDP443Blocked", err)
		}
		for _, network := range []string{"udp", "udp4", "udp6"} {
			target := "1.1.1.1:443"
			if network == "udp6" {
				target = "[2606:4700:4700::1111]:443"
			}
			if _, err := client.DialContext(ctx, network, target); !errors.Is(err, ErrUDP443Blocked) {
				t.Fatalf("DialContext(%q, %q) = %v, want ErrUDP443Blocked", network, target, err)
			}
		}
		if dialCtrlCalls.Load() != callsBeforeBlocked {
			t.Fatalf("expected no Xray dial on blocked UDP/443, dialCtrlCalls went from %d to %d", callsBeforeBlocked, dialCtrlCalls.Load())
		}
	})

	t.Run("vision_blocks_udp443_while_non_443_udp_works", func(t *testing.T) {
		validUUID := "11111111-2222-4333-8444-555555555555"
		vlessPort := startLoopbackVLESSServer(t, validUUID, false)
		probeAddr := startLocalProbeServer(t)
		udpEchoAddr := startLocalUDPEchoServer(t)

		client := NewClient()
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = client.Disconnect(ctx)
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if err := client.Connect(ctx, ConnectConfig{
			ProfileID:   "vision-non443-udp",
			Host:        "127.0.0.1",
			Port:        vlessPort,
			UUID:        validUUID,
			DialTimeout: 5 * time.Second,
			ProbeTarget: probeAddr,
			VLESS: profile.VLESSConfig{
				Network:   "tcp",
				Security:  "none",
				EnableUDP: true,
			},
		}); err != nil {
			t.Fatalf("Connect error = %v", err)
		}

		// Publish an immutable session copy with Flow=xtls-rprx-vision so we exercise
		// Client's UDP/443 filter alongside real loopback non-443 UDP under -race.
		orig := client.active.Load()
		visionCfg := orig.cfg
		visionCfg.VLESS.Flow = "xtls-rprx-vision"
		client.active.Store(&vlessSession{
			epoch:    orig.epoch,
			instance: orig.instance,
			cfg:      visionCfg,
			ctx:      orig.ctx,
			cancel:   orig.cancel,
		})

		if _, err := client.DialUDP(ctx, "1.1.1.1:443"); !errors.Is(err, ErrUDP443Blocked) {
			t.Fatalf("DialUDP(1.1.1.1:443) = %v, want ErrUDP443Blocked", err)
		}
		if _, err := client.DialContext(ctx, "udp", "1.1.1.1:443"); !errors.Is(err, ErrUDP443Blocked) {
			t.Fatalf("DialContext(udp, 1.1.1.1:443) = %v, want ErrUDP443Blocked", err)
		}

		// Non-443 UDP must still work via both DialUDP and DialContext.
		pc, err := client.DialUDP(ctx, udpEchoAddr)
		if err != nil {
			t.Fatalf("DialUDP(%s) error = %v", udpEchoAddr, err)
		}
		udpMsg := []byte("vision-non-443-udp")
		if _, err := pc.WriteTo(udpMsg, nil); err != nil {
			_ = pc.Close()
			t.Fatalf("pc.WriteTo error = %v", err)
		}
		buf := make([]byte, 128)
		_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, err := pc.ReadFrom(buf)
		_ = pc.Close()
		if err != nil {
			t.Fatalf("pc.ReadFrom error = %v", err)
		}
		if !bytes.Equal(buf[:n], udpMsg) {
			t.Fatalf("DialUDP echo = %q, want %q", buf[:n], udpMsg)
		}

		udpConn, err := client.DialContext(ctx, "udp", udpEchoAddr)
		if err != nil {
			t.Fatalf("DialContext(udp, %s) error = %v", udpEchoAddr, err)
		}
		if _, err := udpConn.Write(udpMsg); err != nil {
			_ = udpConn.Close()
			t.Fatalf("udpConn.Write error = %v", err)
		}
		_ = udpConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err = udpConn.Read(buf)
		_ = udpConn.Close()
		if err != nil {
			t.Fatalf("udpConn.Read error = %v", err)
		}
		if !bytes.Equal(buf[:n], udpMsg) {
			t.Fatalf("DialContext(udp) echo = %q, want %q", buf[:n], udpMsg)
		}
	})
}

func TestShouldBlockUDP443(t *testing.T) {
	cases := []struct {
		name string
		cfg  profile.VLESSConfig
		want bool
	}{
		{name: "tcp vision", cfg: profile.VLESSConfig{Network: "tcp", Flow: "xtls-rprx-vision"}, want: true},
		{name: "tcp vision uppercase", cfg: profile.VLESSConfig{Network: "tcp", Flow: " XTLS-RPRX-VISION "}, want: true},
		{name: "xhttp auto", cfg: profile.VLESSConfig{Network: "xhttp", Mode: "auto"}, want: true},
		{name: "xhttp uppercase", cfg: profile.VLESSConfig{Network: " XHTTP "}, want: true},
		{name: "tcp plain", cfg: profile.VLESSConfig{Network: "tcp"}, want: false},
		{name: "grpc", cfg: profile.VLESSConfig{Network: "grpc"}, want: false},
		{name: "ws", cfg: profile.VLESSConfig{Network: "ws"}, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ShouldBlockUDP443(tc.cfg); got != tc.want {
				t.Fatalf("ShouldBlockUDP443(%+v) = %v, want %v", tc.cfg, got, tc.want)
			}
		})
	}
}

type mockCloseWriteConn struct {
	net.Conn
	closeWriteCalled atomic.Bool
	closeCalled      atomic.Bool
}

func (m *mockCloseWriteConn) CloseWrite() error {
	m.closeWriteCalled.Store(true)
	return nil
}

func (m *mockCloseWriteConn) Close() error {
	m.closeCalled.Store(true)
	return nil
}

func TestCountingConnCloseWriteDoesNotAbortStreamingResponse(t *testing.T) {
	t.Run("forwards_CloseWrite_when_supported", func(t *testing.T) {
		mc := &mockCloseWriteConn{}
		cc := &countingConn{Conn: mc}
		if err := cc.CloseWrite(); err != nil {
			t.Fatalf("countingConn.CloseWrite() error = %v", err)
		}
		if !mc.closeWriteCalled.Load() {
			t.Fatal("expected CloseWrite to be forwarded to underlying conn")
		}
		if mc.closeCalled.Load() {
			t.Fatal("Close() must not be called when CloseWrite() is supported")
		}
	})

	t.Run("returns_ErrUnsupported_when_underlying_lacks_CloseWrite", func(t *testing.T) {
		p1, p2 := net.Pipe()
		defer p1.Close()
		defer p2.Close()

		cc := &countingConn{Conn: p1}
		if err := cc.CloseWrite(); !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("countingConn.CloseWrite() error = %v, want errors.ErrUnsupported", err)
		}
	})

	t.Run("loopback_vless_stream_supports_CloseWrite_and_survives", func(t *testing.T) {
		validUUID := "11111111-2222-4333-8444-555555555555"
		vlessPort := startLoopbackVLESSServer(t, validUUID, false)
		probeAddr := startLocalProbeServer(t)
		streamAddr := startLocalStreamingServer(t)

		client := NewClient()
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = client.Disconnect(ctx)
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := client.Connect(ctx, ConnectConfig{
			ProfileID:   "half-close-stream",
			Host:        "127.0.0.1",
			Port:        vlessPort,
			UUID:        validUUID,
			DialTimeout: 5 * time.Second,
			ProbeTarget: probeAddr,
			VLESS: profile.VLESSConfig{
				Network:  "tcp",
				Security: "none",
			},
		}); err != nil {
			t.Fatalf("Connect error = %v", err)
		}

		conn, err := client.DialContext(ctx, "tcp", streamAddr)
		if err != nil {
			t.Fatalf("DialContext error = %v", err)
		}
		defer conn.Close()

		if _, err := io.WriteString(conn, "STREAM\n"); err != nil {
			t.Fatalf("Write request error = %v", err)
		}

		cw, ok := conn.(interface{ CloseWrite() error })
		if !ok {
			t.Fatal("DialContext conn does not implement CloseWrite() error")
		}
		if err := cw.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite() error = %v, want nil", err)
		}
		if _, err := io.WriteString(conn, "after-close-write"); err == nil {
			t.Fatal("expected Write after CloseWrite to fail")
		}

		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		got, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("io.ReadAll after CloseWrite() error = %v (partial=%q)", err, got)
		}
		want := "chunk-1\nchunk-2\nchunk-3\n"
		if string(got) != want {
			t.Fatalf("stream response = %q, want %q", got, want)
		}
	})
}

func TestVLESSStreamConnHalfCloseEOFAndResponse(t *testing.T) {
	uplinkR, uplinkW := pipe.New()
	downlinkR, downlinkW := pipe.New()

	var canceled atomic.Bool
	conn := newVLESSStreamConn(
		&xtransport.Link{Reader: downlinkR, Writer: uplinkW},
		func() { canceled.Store(true) },
		&net.TCPAddr{IP: net.IPv4zero},
		&net.TCPAddr{IP: net.ParseIP("93.184.216.34"), Port: 443},
		false,
	)

	if _, err := io.WriteString(conn, "REQ\n"); err != nil {
		t.Fatalf("conn.Write error = %v", err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("conn.CloseWrite() error = %v", err)
	}
	if canceled.Load() {
		t.Fatal("CloseWrite must not cancel stream context while read side is still open")
	}
	if _, err := io.WriteString(conn, "MORE\n"); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Write after CloseWrite = %v, want io.ErrClosedPipe", err)
	}

	// Remote uplink reader must receive the request followed cleanly by io.EOF.
	uplinkReader := &xbuf.BufferedReader{Reader: uplinkR}
	reqBytes, err := io.ReadAll(uplinkReader)
	if err != nil {
		t.Fatalf("uplink io.ReadAll error = %v", err)
	}
	if string(reqBytes) != "REQ\n" {
		t.Fatalf("uplink got %q, want %q", reqBytes, "REQ\n")
	}

	// Remote downlink writer can still stream response chunks back to client after CloseWrite.
	for _, part := range []string{"RESP-1\n", "RESP-2\n"} {
		mb := xbuf.MergeBytes(nil, []byte(part))
		if err := downlinkW.WriteMultiBuffer(mb); err != nil {
			t.Fatalf("downlink WriteMultiBuffer(%q) error = %v", part, err)
		}
	}
	_ = downlinkW.Close()

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	respBytes, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("conn io.ReadAll error = %v (partial=%q)", err, respBytes)
	}
	if string(respBytes) != "RESP-1\nRESP-2\n" {
		t.Fatalf("downlink got %q, want %q", respBytes, "RESP-1\nRESP-2\n")
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("conn.Close() error = %v", err)
	}
	if !canceled.Load() {
		t.Fatal("expected Close() to invoke streamCancel")
	}
}

func TestVLESSStreamConnReadAndWriteDeadlines(t *testing.T) {
	t.Run("SetReadDeadline_unblocks_idle_Read_and_preserves_stream", func(t *testing.T) {
		validUUID := "11111111-2222-4333-8444-555555555555"
		vlessPort := startLoopbackVLESSServer(t, validUUID, false)
		probeAddr := startLocalProbeServer(t)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen delayed server: %v", err)
		}
		defer ln.Close()

		sendCh := make(chan struct{})
		defer func() {
			select {
			case <-sendCh:
			default:
				close(sendCh)
			}
		}()
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			<-sendCh
			_, _ = io.WriteString(c, "after-timeout")
		}()

		client := NewClient()
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = client.Disconnect(ctx)
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := client.Connect(ctx, ConnectConfig{
			ProfileID:   "read-deadline",
			Host:        "127.0.0.1",
			Port:        vlessPort,
			UUID:        validUUID,
			DialTimeout: 5 * time.Second,
			ProbeTarget: probeAddr,
			VLESS: profile.VLESSConfig{
				Network:  "tcp",
				Security: "none",
			},
		}); err != nil {
			t.Fatalf("Connect error = %v", err)
		}

		conn, err := client.DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("DialContext error = %v", err)
		}
		defer conn.Close()

		type readOut struct {
			n   int
			err error
		}
		readDone := make(chan readOut, 1)
		buf := make([]byte, 64)
		go func() {
			n, rerr := conn.Read(buf)
			readDone <- readOut{n: n, err: rerr}
		}()

		// Give Read a moment to block without deadline, then set a short read deadline dynamically
		// (matching tun2socks half-close tcpWaitTimeout behavior).
		time.Sleep(30 * time.Millisecond)
		if err := conn.SetReadDeadline(time.Now().Add(60 * time.Millisecond)); err != nil {
			t.Fatalf("SetReadDeadline error = %v", err)
		}

		select {
		case out := <-readDone:
			if !errors.Is(out.err, os.ErrDeadlineExceeded) {
				t.Fatalf("Read error = %v (n=%d), want os.ErrDeadlineExceeded", out.err, out.n)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("idle Read did not unblock on SetReadDeadline")
		}

		// Clear deadline, let remote send, and verify stream still delivers data cleanly.
		if err := conn.SetReadDeadline(time.Time{}); err != nil {
			t.Fatalf("clear SetReadDeadline error = %v", err)
		}
		close(sendCh)

		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		got, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("io.ReadAll after deadline exceeded error = %v (partial=%q)", err, got)
		}
		if string(got) != "after-timeout" {
			t.Fatalf("got %q, want %q", got, "after-timeout")
		}
	})

	t.Run("SetWriteDeadline_unblocks_full_pipe_Write", func(t *testing.T) {
		uplinkR, uplinkW := pipe.New(pipe.WithSizeLimit(1024))
		downlinkR, downlinkW := pipe.New()
		defer uplinkR.Interrupt()
		defer downlinkW.Interrupt()

		conn := newVLESSStreamConn(
			&xtransport.Link{Reader: downlinkR, Writer: uplinkW},
			nil,
			&net.TCPAddr{IP: net.IPv4zero},
			&net.TCPAddr{IP: net.ParseIP("93.184.216.34"), Port: 443},
			false,
		)
		defer conn.Close()

		chunk := bytes.Repeat([]byte("w"), 1500)
		if _, err := conn.Write(chunk); err != nil {
			t.Fatalf("initial Write error = %v", err)
		}
		if err := conn.SetWriteDeadline(time.Now().Add(60 * time.Millisecond)); err != nil {
			t.Fatalf("SetWriteDeadline error = %v", err)
		}
		_, err := conn.Write(chunk)
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("blocked Write error = %v, want os.ErrDeadlineExceeded", err)
		}
	})
}

func TestDialContextAndDialUDPCallerCtxCancelDuringDial(t *testing.T) {
	validUUID := "11111111-2222-4333-8444-555555555555"
	vlessPort := startLoopbackVLESSServer(t, validUUID, false)
	probeAddr := startLocalProbeServer(t)

	client := NewClient()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = client.Disconnect(ctx)
	})

	connCtx, connCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer connCancel()
	if err := client.Connect(connCtx, ConnectConfig{
		ProfileID:   "caller-ctx-during-dial",
		Host:        "127.0.0.1",
		Port:        vlessPort,
		UUID:        validUUID,
		DialTimeout: 5 * time.Second,
		ProbeTarget: probeAddr,
		VLESS: profile.VLESSConfig{
			Network:   "tcp",
			Security:  "none",
			EnableUDP: true,
		},
	}); err != nil {
		t.Fatalf("Connect error = %v", err)
	}

	t.Run("DialContext_cancels_when_caller_ctx_cancels_in_flight", func(t *testing.T) {
		started := make(chan struct{})
		observedDone := make(chan error, 1)
		client.dispatchFn = func(ctx context.Context, _ *xcore.Instance, _ xnet.Destination) (*xtransport.Link, error) {
			close(started)
			<-ctx.Done()
			observedDone <- ctx.Err()
			return nil, ctx.Err()
		}
		defer func() { client.dispatchFn = nil }()

		dialCtx, dialCancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, err := client.DialContext(dialCtx, "tcp", "93.184.216.34:443")
			errCh <- err
		}()

		<-started
		dialCancel()

		select {
		case err := <-errCh:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("DialContext error = %v, want context.Canceled", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("DialContext did not unblock on caller ctx cancel")
		}
		select {
		case dErr := <-observedDone:
			if !errors.Is(dErr, context.Canceled) {
				t.Fatalf("dispatch ctx.Err() = %v, want context.Canceled", dErr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("dispatchFn did not observe stream ctx cancel")
		}
	})

	t.Run("DialUDP_times_out_when_caller_ctx_expires_in_flight", func(t *testing.T) {
		started := make(chan struct{})
		observedDone := make(chan error, 1)
		client.dispatchFn = func(ctx context.Context, _ *xcore.Instance, _ xnet.Destination) (*xtransport.Link, error) {
			close(started)
			<-ctx.Done()
			observedDone <- ctx.Err()
			return nil, ctx.Err()
		}
		defer func() { client.dispatchFn = nil }()

		dialCtx, dialCancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer dialCancel()
		errCh := make(chan error, 1)
		go func() {
			_, err := client.DialUDP(dialCtx, "1.1.1.1:53")
			errCh <- err
		}()

		<-started
		select {
		case err := <-errCh:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("DialUDP error = %v, want context.DeadlineExceeded", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("DialUDP did not unblock on caller ctx timeout")
		}
		select {
		case dErr := <-observedDone:
			if !errors.Is(dErr, context.Canceled) && !errors.Is(dErr, context.DeadlineExceeded) {
				t.Fatalf("dispatch ctx.Err() = %v, want cancellation", dErr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("dispatchFn did not observe stream ctx cancel")
		}
	})

	t.Run("DialContext_cleans_up_link_if_caller_cancels_racing_with_dispatch_return", func(t *testing.T) {
		uplinkR, uplinkW := pipe.New()
		downlinkR, downlinkW := pipe.New()
		defer uplinkR.Interrupt()
		defer downlinkW.Interrupt()

		dialCtx, dialCancel := context.WithCancel(context.Background())
		client.dispatchFn = func(ctx context.Context, _ *xcore.Instance, _ xnet.Destination) (*xtransport.Link, error) {
			dialCancel()
			<-ctx.Done()
			return &xtransport.Link{Reader: downlinkR, Writer: uplinkW}, nil
		}
		defer func() { client.dispatchFn = nil }()

		_, err := client.DialContext(dialCtx, "tcp", "93.184.216.34:443")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("DialContext error = %v, want context.Canceled", err)
		}
		// Returned link Writer must be closed and Reader interrupted so neither side leaks.
		if _, rErr := uplinkR.ReadMultiBuffer(); !errors.Is(rErr, io.EOF) && !errors.Is(rErr, io.ErrClosedPipe) {
			t.Fatalf("expected uplinkR closed/EOF after canceled DialContext, got %v", rErr)
		}
		if wErr := downlinkW.WriteMultiBuffer(xbuf.MergeBytes(nil, []byte("x"))); !errors.Is(wErr, io.ErrClosedPipe) {
			t.Fatalf("expected downlinkW ErrClosedPipe after canceled DialContext, got %v", wErr)
		}
	})
}
