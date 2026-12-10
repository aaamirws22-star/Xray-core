// Package masterdnsvpn exposes the original MasterDnsVPN client as a small
// embeddable API for Xray. All tunnel wire behavior remains in the upstream
// internal client packages; this file only adapts configuration and a SOCKS5
// CONNECT handshake to a net.Conn.
package masterdnsvpn

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/third_party/masterdnsvpn/internal/client"
	"github.com/xtls/xray-core/third_party/masterdnsvpn/internal/config"
)

// Settings are the inputs needed to run the upstream client without its
// standalone TOML/SOCKS listener configuration.
type Settings struct {
	Domain             string
	Key                string
	Method             int
	Resolvers          []string
	MaxActiveResolvers int
}

// Tunnel owns one upstream MasterDnsVPN client/runtime, shared by concurrent
// Xray flows belonging to one outbound instance.
type Tunnel struct {
	client *client.Client
	cancel context.CancelFunc
	done   chan struct{}
	errMu  sync.RWMutex
	runErr error
	once   sync.Once
}

func New(settings Settings) (*Tunnel, error) {
	if strings.TrimSpace(settings.Domain) == "" {
		return nil, errors.New("masterdnsvpn: domain is required")
	}
	if settings.Method < 0 || settings.Method > 5 {
		return nil, fmt.Errorf("masterdnsvpn: unsupported encryption method %d", settings.Method)
	}
	if settings.Method != 0 && settings.Key == "" {
		return nil, errors.New("masterdnsvpn: encryption key is required for this method")
	}
	if len(settings.Resolvers) == 0 {
		return nil, errors.New("masterdnsvpn: at least one resolver is required")
	}
	maxActive := settings.MaxActiveResolvers
	if maxActive <= 0 {
		maxActive = min(64, len(settings.Resolvers))
	}
	if maxActive > len(settings.Resolvers) {
		maxActive = len(settings.Resolvers)
	}

	cfg := config.DefaultClientConfig()
	cfg.LogLevel = "ERROR"
	cfg.ProtocolType = "SOCKS5"
	cfg.Domains = []string{strings.TrimSuffix(strings.TrimSpace(settings.Domain), ".")}
	cfg.DataEncryptionMethod = settings.Method
	cfg.EncryptionKey = settings.Key
	cfg.MaxActiveResolvers = maxActive
	cfg.ListenIP = "127.0.0.1"
	cfg.ListenPort = 0
	cfg.DisableTCPListener = true
	cfg.SOCKS5Auth = false
	cfg.AutoSaveRankedResolvers = false
	cfg.LocalDNSCachePersist = false
	cfg.TunnelProcessWorkers = max(cfg.TunnelProcessWorkers, 1)
	cfg.Resolvers = make([]config.ResolverAddress, 0, len(settings.Resolvers))
	for i, raw := range settings.Resolvers {
		resolver, err := parseResolver(raw)
		if err != nil {
			return nil, fmt.Errorf("masterdnsvpn: resolver %d: %w", i, err)
		}
		cfg.Resolvers = append(cfg.Resolvers, resolver)
	}

	upstream, err := client.BootstrapLoadedConfig(cfg, "")
	if err != nil {
		return nil, fmt.Errorf("masterdnsvpn: initialize upstream client: %w", err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	t := &Tunnel{client: upstream, cancel: cancel, done: make(chan struct{})}
	go func() {
		err := upstream.Run(runCtx)
		t.errMu.Lock()
		t.runErr = err
		t.errMu.Unlock()
		close(t.done)
	}()
	return t, nil
}

func parseResolver(raw string) (config.ResolverAddress, error) {
	host, portText, err := net.SplitHostPort(raw)
	if err != nil {
		if ip := net.ParseIP(strings.Trim(raw, "[]")); ip != nil {
			return config.ResolverAddress{IP: ip.String(), Port: 53}, nil
		}
		return config.ResolverAddress{}, fmt.Errorf("expected an IP address or host:port: %w", err)
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return config.ResolverAddress{}, fmt.Errorf("resolver host %q is not an IP address", host)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return config.ResolverAddress{}, fmt.Errorf("invalid resolver port %q", portText)
	}
	return config.ResolverAddress{IP: ip.String(), Port: port}, nil
}

// WaitReady blocks until upstream MTU negotiation and session initialization
// succeed, or the caller/runtime context ends. The original client exposes
// SessionReady; its Run loop performs the real upstream initialization.
func (t *Tunnel) WaitReady(ctx context.Context) error {
	if t == nil {
		return errors.New("masterdnsvpn: nil tunnel")
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-t.done:
			t.errMu.RLock()
			err := t.runErr
			t.errMu.RUnlock()
			if err != nil {
				return err
			}
			return errors.New("masterdnsvpn: upstream runtime stopped")
		default:
		}
		if t.client.SessionReady() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.done:
			t.errMu.RLock()
			err := t.runErr
			t.errMu.RUnlock()
			if err != nil {
				return err
			}
			return errors.New("masterdnsvpn: upstream runtime stopped before session became ready")
		case <-ticker.C:
		}
	}
}

// DialStream creates a MasterDnsVPN stream by performing the upstream
// client's native SOCKS5 CONNECT handshake on an in-memory connection.
func (t *Tunnel) DialStream(ctx context.Context, address string, port uint16) (net.Conn, error) {
	if err := t.WaitReady(ctx); err != nil {
		return nil, err
	}
	clientConn, serverConn, err := newTCPConnPair()
	if err != nil {
		return nil, fmt.Errorf("masterdnsvpn: create in-process stream pair: %w", err)
	}
	go t.client.HandleSOCKS5(ctx, serverConn)
	fail := func(err error) (net.Conn, error) {
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = clientConn.SetDeadline(deadline)
	}
	if _, err := clientConn.Write([]byte{5, 1, 0}); err != nil {
		return fail(fmt.Errorf("masterdnsvpn: SOCKS method negotiation: %w", err))
	}
	var greeting [2]byte
	if _, err := io.ReadFull(clientConn, greeting[:]); err != nil {
		return fail(fmt.Errorf("masterdnsvpn: SOCKS method response: %w", err))
	}
	if greeting != [2]byte{5, 0} {
		return fail(fmt.Errorf("masterdnsvpn: upstream SOCKS method rejected: %v", greeting))
	}
	request, err := socksConnectRequest(address, port)
	if err != nil {
		return fail(err)
	}
	if _, err := clientConn.Write(request); err != nil {
		return fail(fmt.Errorf("masterdnsvpn: SOCKS CONNECT request: %w", err))
	}
	var replyHead [4]byte
	if _, err := io.ReadFull(clientConn, replyHead[:]); err != nil {
		return fail(fmt.Errorf("masterdnsvpn: SOCKS CONNECT response: %w", err))
	}
	if replyHead[0] != 5 || replyHead[1] != 0 {
		return fail(fmt.Errorf("masterdnsvpn: upstream CONNECT failed (reply=%d)", replyHead[1]))
	}
	var addrLen int
	switch replyHead[3] {
	case 1:
		addrLen = 4
	case 4:
		addrLen = 16
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(clientConn, length[:]); err != nil {
			return fail(fmt.Errorf("masterdnsvpn: SOCKS reply domain length: %w", err))
		}
		addrLen = int(length[0])
	default:
		return fail(fmt.Errorf("masterdnsvpn: unsupported SOCKS reply address type %d", replyHead[3]))
	}
	if _, err := io.CopyN(io.Discard, clientConn, int64(addrLen+2)); err != nil {
		return fail(fmt.Errorf("masterdnsvpn: SOCKS reply address: %w", err))
	}
	_ = clientConn.SetDeadline(time.Time{})
	go func() {
		select {
		case <-ctx.Done():
			_ = clientConn.Close()
		case <-t.done:
			_ = clientConn.Close()
		}
	}()
	return clientConn, nil
}

func newTCPConnPair() (net.Conn, net.Conn, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	defer listener.Close()
	clientConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		return nil, nil, err
	}
	serverConn, err := listener.Accept()
	if err != nil {
		_ = clientConn.Close()
		return nil, nil, err
	}
	if clientTCP, ok := clientConn.(*net.TCPConn); ok {
		_ = clientTCP.SetNoDelay(true)
	}
	if serverTCP, ok := serverConn.(*net.TCPConn); ok {
		_ = serverTCP.SetNoDelay(true)
	}
	return clientConn, serverConn, nil
}

func socksConnectRequest(address string, port uint16) ([]byte, error) {
	request := []byte{5, 1, 0}
	if ip := net.ParseIP(strings.Trim(address, "[]")); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			request = append(request, 1)
			request = append(request, ip4...)
		} else {
			request = append(request, 4)
			request = append(request, ip.To16()...)
		}
	} else {
		if len(address) == 0 || len(address) > 255 {
			return nil, fmt.Errorf("masterdnsvpn: invalid destination domain length %d", len(address))
		}
		request = append(request, 3, byte(len(address)))
		request = append(request, address...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	request = append(request, p[:]...)
	return request, nil
}

// Close stops the shared upstream runtime and closes all associated client
// resources. It is safe to call more than once.
func (t *Tunnel) Close() error {
	if t == nil {
		return nil
	}
	t.once.Do(func() { t.cancel() })
	select {
	case <-t.done:
	case <-time.After(5 * time.Second):
		return errors.New("masterdnsvpn: timed out stopping runtime")
	}
	return nil
}
