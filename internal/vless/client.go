package vless

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	xsession "github.com/xtls/xray-core/common/session"
	xcore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	defaultDialTimeout        = 15 * time.Second
	defaultRTTRefreshInterval = 30 * time.Second
	defaultProbeHost          = "1.1.1.1"
	defaultProbePort          = 80
	defaultProbeHTTPHost      = "cp.cloudflare.com"
	defaultProbePath          = "/generate_204"
)

// ConnectionState describes the current VLESS tunnel lifecycle state.
type ConnectionState string

const (
	StateDisconnected ConnectionState = "disconnected"
	StateConnecting   ConnectionState = "connecting"
	StateConnected    ConnectionState = "connected"
	StateReconnecting ConnectionState = "reconnecting"
	StateError        ConnectionState = "error"
)

// Snapshot is an immutable point-in-time view of VLESS tunnel state and telemetry.
type Snapshot struct {
	State       ConnectionState
	ProfileID   string
	Host        string
	Port        int
	Attempt     int
	RTTMs       int64
	RxBytes     uint64
	TxBytes     uint64
	ConnectedAt time.Time
	LastError   *MappedError
}

// Engine owns the Xray-core VLESS instance lifecycle, dialing, RTT probes, and byte counters.
type Engine interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	DialUDP(ctx context.Context, address string) (net.PacketConn, error)
	Connect(ctx context.Context, cfg ConnectConfig) error
	Disconnect(ctx context.Context) error
	MeasureRTT(ctx context.Context) (time.Duration, error)
	Snapshot() Snapshot
	Subscribe(fn func(Snapshot)) (unsubscribe func())
}

type dialCtrlEntry struct {
	sessionID uint64
	fn        func(network, address string, c syscall.RawConn) error
}

var (
	registerDialCtrlOnce sync.Once
	activeDialCtrl       atomic.Pointer[dialCtrlEntry]
	dialCtrlInitErr      error
	xrayNewMu            sync.Mutex
)

func ensureDialerController() error {
	registerDialCtrlOnce.Do(func() {
		xrayNewMu.Lock()
		defer xrayNewMu.Unlock()
		dialCtrlInitErr = internet.RegisterDialerController(func(network, address string, conn syscall.RawConn) error {
			entry := activeDialCtrl.Load()
			if entry == nil || entry.fn == nil {
				return nil
			}
			return entry.fn(network, address, conn)
		})
	})
	return dialCtrlInitErr
}

func setDialControl(sessionID uint64, fn func(network, address string, c syscall.RawConn) error) error {
	if err := ensureDialerController(); err != nil {
		return err
	}
	if fn == nil {
		activeDialCtrl.Store(nil)
		return nil
	}
	activeDialCtrl.Store(&dialCtrlEntry{
		sessionID: sessionID,
		fn:        fn,
	})
	return nil
}

func clearDialControl(sessionID uint64) {
	for {
		cur := activeDialCtrl.Load()
		if cur == nil || cur.sessionID != sessionID {
			return
		}
		if activeDialCtrl.CompareAndSwap(cur, nil) {
			return
		}
	}
}

type vlessSession struct {
	epoch    uint64
	instance *xcore.Instance
	cfg      ConnectConfig
	ctx      context.Context
	cancel   context.CancelFunc
	closed   atomic.Bool
}

func (s *vlessSession) close() {
	if s == nil {
		return
	}
	if s.closed.Swap(true) {
		return
	}
	if s.cancel != nil {
		s.cancel()
	}
	if s.instance != nil {
		_ = s.instance.Close()
	}
	clearDialControl(s.epoch)
}

type runControl struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

type subscriberEntry struct {
	id uint64
	fn func(Snapshot)
}

// Client implements Engine using an embedded Xray-core instance with lock-free
// session lookup, generation-guarded DialerController bridging, and atomic counters.
type Client struct {
	epoch   atomic.Uint64
	active  atomic.Pointer[vlessSession]
	rxBytes atomic.Uint64
	txBytes atomic.Uint64
	rttMs   atomic.Int64

	stateMu     sync.Mutex
	snap        Snapshot
	run         *runControl
	nextSubID   uint64
	subscribers []subscriberEntry

	probeFn     func(ctx context.Context, inst *xcore.Instance, cfg ConnectConfig) (time.Duration, error)
	rttInterval time.Duration
}

var _ Engine = (*Client)(nil)

// NewClient constructs a disconnected VLESS tunnel Client.
func NewClient() *Client {
	_ = ensureDialerController()
	return &Client{
		snap: Snapshot{
			State: StateDisconnected,
		},
		rttInterval: defaultRTTRefreshInterval,
	}
}

// Connect builds and starts an Xray-core VLESS instance, probes connectivity
// to verify the handshake and UUID, and transitions to StateConnected.
func (c *Client) Connect(ctx context.Context, cfg ConnectConfig) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultDialTimeout
	}

	myEpoch, prevRun, newRun := c.beginRun(cfg)
	if prev := c.active.Swap(nil); prev != nil {
		prev.close()
	}
	if prevRun != nil {
		prevRun.cancel()
		if err := waitForWG(ctx, &prevRun.wg); err != nil {
			newRun.cancel()
			newRun.wg.Done()
			return err
		}
	}

	c.rxBytes.Store(0)
	c.txBytes.Store(0)
	c.rttMs.Store(0)

	c.updateStateIfEpoch(myEpoch, func(s *Snapshot) {
		*s = Snapshot{
			State:     StateConnecting,
			ProfileID: cfg.ProfileID,
			Host:      cfg.Host,
			Port:      cfg.Port,
			Attempt:   1,
		}
	})

	coreCfg, err := BuildXrayConfig(cfg)
	if err != nil {
		mapped := MapError(err)
		c.failInitialConnect(myEpoch, newRun, mapped)
		return mapped
	}

	xrayNewMu.Lock()
	inst, err := xcore.New(coreCfg)
	xrayNewMu.Unlock()
	if err != nil {
		mapped := MapError(err)
		c.failInitialConnect(myEpoch, newRun, mapped)
		return mapped
	}

	if err := setDialControl(myEpoch, cfg.DialControl); err != nil {
		_ = inst.Close()
		mapped := MapError(err)
		c.failInitialConnect(myEpoch, newRun, mapped)
		return mapped
	}

	if err := inst.Start(); err != nil {
		_ = inst.Close()
		clearDialControl(myEpoch)
		mapped := MapError(err)
		c.failInitialConnect(myEpoch, newRun, mapped)
		return mapped
	}

	dialCtx, dialCancel := context.WithCancel(newRun.ctx)
	stopCallerWatch := context.AfterFunc(ctx, dialCancel)
	attemptCtx, attemptCancel := context.WithTimeout(dialCtx, cfg.DialTimeout)
	stopProbeClose := context.AfterFunc(attemptCtx, func() {
		_ = inst.Close()
	})

	rtt, probeErr := c.runProbe(attemptCtx, inst, cfg)

	stoppedCleanly := stopProbeClose()
	attemptCancel()
	stopCallerWatch()
	dialCancel()

	if probeErr != nil || !stoppedCleanly {
		_ = inst.Close()
		clearDialControl(myEpoch)
		if c.epoch.Load() != myEpoch || newRun.ctx.Err() != nil {
			newRun.cancel()
			newRun.wg.Done()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return context.Canceled
		}
		if probeErr == nil {
			probeErr = attemptCtx.Err()
		}
		if errors.Is(probeErr, context.Canceled) && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			probeErr = ctx.Err()
		}
		mapped := MapError(probeErr)
		c.failInitialConnect(myEpoch, newRun, mapped)
		return mapped
	}

	c.rttMs.Store(rtt.Milliseconds())
	sessCtx, sessCancel := context.WithCancel(context.Background())
	sess := &vlessSession{
		epoch:    myEpoch,
		instance: inst,
		cfg:      cfg,
		ctx:      sessCtx,
		cancel:   sessCancel,
	}

	c.active.Store(sess)
	if c.epoch.Load() != myEpoch || newRun.ctx.Err() != nil {
		c.active.CompareAndSwap(sess, nil)
		sess.close()
		newRun.cancel()
		newRun.wg.Done()
		return context.Canceled
	}

	c.startRTTLoop(newRun, sess)
	newRun.wg.Done()

	c.updateStateIfEpoch(myEpoch, func(s *Snapshot) {
		s.State = StateConnected
		s.ProfileID = cfg.ProfileID
		s.Host = cfg.Host
		s.Port = cfg.Port
		s.Attempt = 0
		s.ConnectedAt = time.Now()
		s.LastError = nil
	})
	return nil
}

// Disconnect terminates any active VLESS session, clears DialControl ownership,
// stops background probes, and resets state to StateDisconnected.
func (c *Client) Disconnect(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	disconnEpoch := c.epoch.Add(1)
	if prev := c.active.Swap(nil); prev != nil {
		prev.close()
	}

	c.stateMu.Lock()
	prevRun := c.run
	c.run = nil
	c.stateMu.Unlock()

	if prevRun != nil {
		prevRun.cancel()
		if err := waitForWG(ctx, &prevRun.wg); err != nil {
			return err
		}
	}

	c.rttMs.Store(0)
	c.updateStateIfEpoch(disconnEpoch, func(s *Snapshot) {
		s.State = StateDisconnected
		s.Attempt = 0
		s.ConnectedAt = time.Time{}
		s.LastError = nil
	})
	return nil
}

// DialContext opens a TCP or connected UDP stream through the active VLESS instance
// and wraps it with atomic RxBytes/TxBytes tracking.
func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx == nil {
		return nil, errors.New("vless: nil context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sess := c.active.Load()
	if sess == nil || sess.closed.Load() || sess.instance == nil || sess.ctx == nil {
		return nil, ErrNotConnected
	}

	host, port, xAddr, err := parseTargetAddress(address)
	if err != nil {
		return nil, err
	}

	var dest xnet.Destination
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "tcp", "tcp4", "tcp6":
		dest = xnet.TCPDestination(xAddr, xnet.Port(port))
	case "udp", "udp4", "udp6":
		if isUDP443BlockedForSession(sess, port) {
			return nil, ErrUDP443Blocked
		}
		dest = xnet.UDPDestination(xAddr, xnet.Port(port))
	default:
		return nil, fmt.Errorf("vless: unsupported network %q for host %s", network, host)
	}

	conn, err := xcore.Dial(sess.ctx, sess.instance, dest)
	if err != nil {
		if c.active.Load() != sess || sess.closed.Load() {
			return nil, ErrNotConnected
		}
		return nil, err
	}

	return &countingConn{
		Conn: conn,
		rx:   &c.rxBytes,
		tx:   &c.txBytes,
	}, nil
}

// DialUDP opens a connected packet-preserving UDP session for address through the active VLESS instance.
func (c *Client) DialUDP(ctx context.Context, address string) (net.PacketConn, error) {
	if ctx == nil {
		return nil, errors.New("vless: nil context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sess := c.active.Load()
	if sess == nil || sess.closed.Load() || sess.instance == nil || sess.ctx == nil {
		return nil, ErrNotConnected
	}

	host, port, xAddr, err := parseTargetAddress(address)
	if err != nil {
		return nil, err
	}
	if isUDP443BlockedForSession(sess, port) {
		return nil, ErrUDP443Blocked
	}

	dest := xnet.UDPDestination(xAddr, xnet.Port(port))
	conn, err := xcore.Dial(sess.ctx, sess.instance, dest)
	if err != nil {
		if c.active.Load() != sess || sess.closed.Load() {
			return nil, ErrNotConnected
		}
		return nil, err
	}

	var remoteAddr net.Addr
	if ip := net.ParseIP(host); ip != nil {
		remoteAddr = &net.UDPAddr{IP: ip, Port: port}
	} else {
		remoteAddr = &net.UDPAddr{IP: net.IPv4(198, 18, 0, 1), Port: port}
	}

	return newVLESSPacketConn(
		conn,
		remoteAddr,
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0},
		&c.rxBytes,
		&c.txBytes,
	), nil
}

// MeasureRTT executes an active probe over the VLESS tunnel and updates the stored RTT telemetry.
func (c *Client) MeasureRTT(ctx context.Context) (time.Duration, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	sess := c.active.Load()
	if sess == nil || sess.closed.Load() {
		return 0, ErrNotConnected
	}

	rtt, err := c.runProbe(ctx, sess.instance, sess.cfg)
	if err != nil {
		if c.active.Load() != sess || sess.closed.Load() {
			return 0, ErrNotConnected
		}
		return 0, err
	}

	if c.epoch.Load() == sess.epoch {
		c.rttMs.Store(rtt.Milliseconds())
	}
	return rtt, nil
}

// Snapshot returns a consistent snapshot of connection state and atomic telemetry counters.
func (c *Client) Snapshot() Snapshot {
	c.stateMu.Lock()
	snap := c.snap
	c.stateMu.Unlock()

	snap.RxBytes = c.rxBytes.Load()
	snap.TxBytes = c.txBytes.Load()
	snap.RTTMs = c.rttMs.Load()
	return snap
}

// Subscribe registers a callback invoked on connection state changes without holding locks.
func (c *Client) Subscribe(fn func(Snapshot)) (unsubscribe func()) {
	if fn == nil {
		return func() {}
	}

	c.stateMu.Lock()
	c.nextSubID++
	id := c.nextSubID
	c.subscribers = append(c.subscribers, subscriberEntry{id: id, fn: fn})
	c.stateMu.Unlock()

	var once atomic.Bool
	return func() {
		if once.Swap(true) {
			return
		}
		c.stateMu.Lock()
		for i, entry := range c.subscribers {
			if entry.id == id {
				c.subscribers = slices.Delete(c.subscribers, i, i+1)
				break
			}
		}
		c.stateMu.Unlock()
	}
}

func (c *Client) beginRun(cfg ConnectConfig) (uint64, *runControl, *runControl) {
	runCtx, runCancel := context.WithCancel(context.Background())
	newRun := &runControl{
		ctx:    runCtx,
		cancel: runCancel,
	}
	newRun.wg.Add(1)

	c.stateMu.Lock()
	myEpoch := c.epoch.Add(1)
	prevRun := c.run
	c.run = newRun
	c.snap.ProfileID = cfg.ProfileID
	c.snap.Host = cfg.Host
	c.snap.Port = cfg.Port
	c.stateMu.Unlock()

	return myEpoch, prevRun, newRun
}

func (c *Client) failInitialConnect(myEpoch uint64, run *runControl, mapped *MappedError) {
	c.updateStateIfEpoch(myEpoch, func(s *Snapshot) {
		s.State = StateError
		s.Attempt = 0
		s.ConnectedAt = time.Time{}
		s.LastError = mapped
	})
	run.cancel()
	run.wg.Done()
}

func (c *Client) updateStateIfEpoch(targetEpoch uint64, mutate func(*Snapshot)) {
	c.stateMu.Lock()
	if c.epoch.Load() != targetEpoch {
		c.stateMu.Unlock()
		return
	}
	mutate(&c.snap)
	snap := c.snap
	subs := slices.Clone(c.subscribers)
	c.stateMu.Unlock()

	snap.RxBytes = c.rxBytes.Load()
	snap.TxBytes = c.txBytes.Load()
	snap.RTTMs = c.rttMs.Load()

	for _, sub := range subs {
		sub.fn(snap)
	}
}

func (c *Client) startRTTLoop(run *runControl, sess *vlessSession) {
	interval := c.rttInterval
	if interval <= 0 {
		interval = defaultRTTRefreshInterval
	}

	run.wg.Add(1)
	go func() {
		defer run.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-run.ctx.Done():
				return
			case <-ticker.C:
				if c.epoch.Load() != sess.epoch || sess.closed.Load() {
					return
				}
				probeTimeout := sess.cfg.DialTimeout
				if probeTimeout <= 0 || probeTimeout > 10*time.Second {
					probeTimeout = 10 * time.Second
				}
				probeCtx, cancel := context.WithTimeout(run.ctx, probeTimeout)
				rtt, err := c.runProbe(probeCtx, sess.instance, sess.cfg)
				cancel()
				if err == nil && c.epoch.Load() == sess.epoch {
					c.rttMs.Store(rtt.Milliseconds())
				}
			}
		}
	}()
}

func (c *Client) runProbe(ctx context.Context, inst *xcore.Instance, cfg ConnectConfig) (time.Duration, error) {
	if c.probeFn != nil {
		return c.probeFn(ctx, inst, cfg)
	}
	return defaultProbe(ctx, inst, cfg)
}

type outboundErrTracker struct {
	mu  sync.Mutex
	err error
}

func (t *outboundErrTracker) SubmitError(err error) {
	if err == nil {
		return
	}
	t.mu.Lock()
	if t.err == nil {
		t.err = err
	}
	t.mu.Unlock()
}

func (t *outboundErrTracker) Load() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.err
}

func defaultProbe(ctx context.Context, inst *xcore.Instance, cfg ConnectConfig) (time.Duration, error) {
	host, port, httpHost, path, err := resolveProbeTarget(cfg)
	if err != nil {
		return 0, err
	}
	xAddr := xnet.ParseAddress(host)
	if xAddr == nil {
		return 0, fmt.Errorf("%w: invalid probe address %q", ErrInvalidConfig, host)
	}

	var tracker outboundErrTracker
	dialCtx := xsession.TrackedConnectionError(ctx, &tracker)

	dest := xnet.TCPDestination(xAddr, xnet.Port(port))
	start := time.Now()
	conn, err := xcore.Dial(dialCtx, inst, dest)
	if err != nil {
		if tracked := tracker.Load(); tracked != nil {
			return 0, tracked
		}
		return 0, err
	}
	defer conn.Close()

	stopClose := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopClose()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	req := fmt.Sprintf("HEAD %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, httpHost)
	if _, err := io.WriteString(conn, req); err != nil {
		if !stopClose() && ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if tracked := tracker.Load(); tracked != nil {
			return 0, tracked
		}
		return 0, err
	}

	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if n == 0 && err != nil {
		if !stopClose() && ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if tracked := tracker.Load(); tracked != nil {
			return 0, tracked
		}
		return 0, err
	}

	return time.Since(start), nil
}

func resolveProbeTarget(cfg ConnectConfig) (host string, port int, httpHost string, path string, err error) {
	if target := strings.TrimSpace(cfg.ProbeTarget); target != "" {
		h, p, _, splitErr := parseTargetAddress(target)
		if splitErr != nil {
			return "", 0, "", "", splitErr
		}
		httpHost = h
		if net.ParseIP(h) != nil {
			httpHost = defaultProbeHTTPHost
		}
		return h, p, httpHost, defaultProbePath, nil
	}

	if rawURL := strings.TrimSpace(cfg.ProbeURL); rawURL != "" {
		u, parseErr := url.Parse(rawURL)
		if parseErr != nil || u.Hostname() == "" {
			return "", 0, "", "", fmt.Errorf("%w: invalid probe URL %q", ErrInvalidConfig, rawURL)
		}
		h := u.Hostname()
		p := defaultProbePort
		if portStr := u.Port(); portStr != "" {
			parsedPort, convErr := strconv.Atoi(portStr)
			if convErr != nil || parsedPort < 1 || parsedPort > maxPort {
				return "", 0, "", "", fmt.Errorf("%w: invalid probe URL port %q", ErrInvalidConfig, portStr)
			}
			p = parsedPort
		}
		reqPath := u.RequestURI()
		if reqPath == "" {
			reqPath = defaultProbePath
		}
		return h, p, u.Host, reqPath, nil
	}

	return defaultProbeHost, defaultProbePort, defaultProbeHTTPHost, defaultProbePath, nil
}

func isUDP443BlockedForSession(sess *vlessSession, port int) bool {
	return port == 443 && strings.EqualFold(strings.TrimSpace(sess.cfg.VLESS.Flow), "xtls-rprx-vision")
}

func parseTargetAddress(address string) (string, int, xnet.Address, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return "", 0, nil, fmt.Errorf("vless: invalid address %q: %w", address, err)
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return "", 0, nil, fmt.Errorf("vless: empty host in address %q", address)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > maxPort {
		return "", 0, nil, fmt.Errorf("vless: invalid port %q in address %q", portStr, address)
	}
	xAddr := xnet.ParseAddress(host)
	if xAddr == nil {
		return "", 0, nil, fmt.Errorf("vless: unparseable address host %q", host)
	}
	return host, port, xAddr, nil
}

func waitForWG(ctx context.Context, wg *sync.WaitGroup) error {
	if wg == nil {
		return nil
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type countingConn struct {
	net.Conn
	rx *atomic.Uint64
	tx *atomic.Uint64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.rx.Add(uint64(n))
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.tx.Add(uint64(n))
	}
	return n, err
}

// CloseWrite forwards TCP half-close shutdowns when supported by the underlying conn.
func (c *countingConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// CloseRead forwards TCP read-side shutdowns when supported by the underlying conn.
func (c *countingConn) CloseRead() error {
	if cr, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return cr.CloseRead()
	}
	return nil
}

type udpReadResult struct {
	data []byte
	err  error
}

type vlessPacketConn struct {
	conn       net.Conn
	remoteAddr net.Addr
	localAddr  net.Addr
	rx         *atomic.Uint64
	tx         *atomic.Uint64

	readCh    chan udpReadResult
	closeCh   chan struct{}
	closeOnce sync.Once
	readerWG  sync.WaitGroup

	mu            sync.Mutex
	readDeadline  time.Time
	readNotifyCh  chan struct{}
	writeDeadline time.Time
	writeNotifyCh chan struct{}
}

func newVLESSPacketConn(conn net.Conn, remoteAddr, localAddr net.Addr, rx, tx *atomic.Uint64) *vlessPacketConn {
	pc := &vlessPacketConn{
		conn:          conn,
		remoteAddr:    remoteAddr,
		localAddr:     localAddr,
		rx:            rx,
		tx:            tx,
		readCh:        make(chan udpReadResult, 32),
		closeCh:       make(chan struct{}),
		readNotifyCh:  make(chan struct{}),
		writeNotifyCh: make(chan struct{}),
	}
	pc.readerWG.Add(1)
	go pc.readLoop()
	return pc
}

func (c *vlessPacketConn) readLoop() {
	defer c.readerWG.Done()
	defer close(c.readCh)

	buf := make([]byte, 64*1024)
	for {
		n, err := c.conn.Read(buf)
		if n > 0 {
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			select {
			case c.readCh <- udpReadResult{data: pkt}:
			case <-c.closeCh:
				return
			}
		}
		if err != nil {
			select {
			case c.readCh <- udpReadResult{err: err}:
			case <-c.closeCh:
			}
			return
		}
	}
}

func (c *vlessPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		select {
		case <-c.closeCh:
			return 0, c.remoteAddr, net.ErrClosed
		default:
		}

		c.mu.Lock()
		dl := c.readDeadline
		notify := c.readNotifyCh
		c.mu.Unlock()

		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, c.remoteAddr, os.ErrDeadlineExceeded
			}
			timer := time.NewTimer(rem)
			select {
			case <-c.closeCh:
				timer.Stop()
				return 0, c.remoteAddr, net.ErrClosed
			case res, ok := <-c.readCh:
				timer.Stop()
				return c.deliverRead(p, res, ok)
			case <-notify:
				timer.Stop()
				continue
			case <-timer.C:
				return 0, c.remoteAddr, os.ErrDeadlineExceeded
			}
		}

		select {
		case <-c.closeCh:
			return 0, c.remoteAddr, net.ErrClosed
		case res, ok := <-c.readCh:
			return c.deliverRead(p, res, ok)
		case <-notify:
			continue
		}
	}
}

func (c *vlessPacketConn) deliverRead(p []byte, res udpReadResult, ok bool) (int, net.Addr, error) {
	if !ok {
		select {
		case <-c.closeCh:
			return 0, c.remoteAddr, net.ErrClosed
		default:
			return 0, c.remoteAddr, io.EOF
		}
	}
	if res.err != nil {
		return 0, c.remoteAddr, res.err
	}
	n := copy(p, res.data)
	if n > 0 {
		c.rx.Add(uint64(n))
	}
	if n < len(res.data) {
		return n, c.remoteAddr, io.ErrShortBuffer
	}
	return n, c.remoteAddr, nil
}

func (c *vlessPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case <-c.closeCh:
		return 0, net.ErrClosed
	default:
	}

	c.mu.Lock()
	initialDL := c.writeDeadline
	c.mu.Unlock()
	if !initialDL.IsZero() && !initialDL.After(time.Now()) {
		return 0, os.ErrDeadlineExceeded
	}

	payload := slices.Clone(p)
	type writeRes struct {
		n   int
		err error
	}
	done := make(chan writeRes, 1)
	go func() {
		n, err := c.conn.Write(payload)
		if n > 0 {
			c.tx.Add(uint64(n))
		}
		done <- writeRes{n: n, err: err}
	}()

	for {
		c.mu.Lock()
		dl := c.writeDeadline
		notify := c.writeNotifyCh
		c.mu.Unlock()

		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer := time.NewTimer(rem)
			select {
			case <-c.closeCh:
				timer.Stop()
				return 0, net.ErrClosed
			case res := <-done:
				timer.Stop()
				return res.n, res.err
			case <-notify:
				timer.Stop()
				continue
			case <-timer.C:
				return 0, os.ErrDeadlineExceeded
			}
		}

		select {
		case <-c.closeCh:
			return 0, net.ErrClosed
		case res := <-done:
			return res.n, res.err
		case <-notify:
			continue
		}
	}
}

func (c *vlessPacketConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.closeCh)
		err = c.conn.Close()
		c.readerWG.Wait()
	})
	return err
}

func (c *vlessPacketConn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *vlessPacketConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	_ = c.SetWriteDeadline(t)
	return nil
}

func (c *vlessPacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	close(c.readNotifyCh)
	c.readNotifyCh = make(chan struct{})
	c.mu.Unlock()
	return nil
}

func (c *vlessPacketConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	close(c.writeNotifyCh)
	c.writeNotifyCh = make(chan struct{})
	c.mu.Unlock()
	return nil
}
