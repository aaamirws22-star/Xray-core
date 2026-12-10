// Package masterdnsvpn server bridge: exposes the original MasterDnsVPN
// server (internal/udpserver) as a small embeddable API for Xray. All tunnel
// wire behavior — session engine, ARQ, frame parsing, decryption, TXT
// response building — remains in the upstream server packages; this file
// only adapts configuration and packet feeding to the Xray inbound.
package masterdnsvpn

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/third_party/masterdnsvpn/internal/config"
	"github.com/xtls/xray-core/third_party/masterdnsvpn/internal/logger"
	"github.com/xtls/xray-core/third_party/masterdnsvpn/internal/security"
	udpserver "github.com/xtls/xray-core/third_party/masterdnsvpn/internal/udpserver"
)

// ServerSettings are the inputs needed to run the upstream server without
// its standalone TOML/file configuration. There is NO inbound-level key:
// each client carries its own key (the literal ENCRYPTION_KEY text, not
// hex-decoded, identical to the client side), and one upstream engine is
// created per client key.
type ServerSettings struct {
	Domain string
	Method int
	// Clients are the per-client keys (panel clients). One upstream server
	// instance is created per key, because the upstream engine holds a
	// single codec/key per instance. A client entry with an empty key is
	// skipped (method != 0); with method 0 a single keyless instance is
	// created instead, so the tunnel works without keys.
	Clients []ClientKey
}

// ClientKey is one per-client key for a masterdns inbound.
type ClientKey struct {
	Name string
	Key  string
}

// Server owns the upstream MasterDnsVPN server engines for one Xray
// inbound: one engine per client key, shared by all inbound connections.
// A client's session stays on its own key's engine, because only that
// engine can decrypt its frames. names parallels servers: the client name
// (panel email) that owns each engine, so the handler can attribute a
// packet to the client whose key decrypted it.
type Server struct {
	servers []*udpserver.Server
	names   []string
	cancel  context.CancelFunc
	done    <-chan struct{}
	once    sync.Once
}

// NewServer constructs the upstream server engines with upstream defaults
// (config.DefaultServerConfig) plus the Xray-provided domain/method and
// one engine per client key. The standalone server's file-based key loading
// (security.EnsureServerEncryptionKey) is intentionally bypassed: Xray
// supplies the literal keys in its config, exactly like the outbound
// supplies it to the client. The server's own UDP listeners are not
// started; the Xray transport owns the listen socket and feeds packets via
// HandlePacket.
//
// An inbound with no usable client keys still constructs successfully:
// with method 0 it runs one keyless engine; with method != 0 it runs with
// no engines and answers nothing until a client is added, so creating an
// inbound before its first client never breaks Xray startup. A client
// whose codec fails to initialize is skipped rather than failing the whole
// inbound, so one bad client key cannot take the inbound down.
func NewServer(settings ServerSettings) (*Server, error) {
	domain := strings.TrimSuffix(strings.TrimSpace(settings.Domain), ".")
	if domain == "" {
		return nil, errors.New("masterdnsvpn: server domain is required")
	}
	if settings.Method < 0 || settings.Method > 5 {
		return nil, fmt.Errorf("masterdnsvpn: unsupported encryption method %d", settings.Method)
	}
	log := logger.New("MasterDNS Server", "ERROR")
	servers := make([]*udpserver.Server, 0, len(settings.Clients))
	names := make([]string, 0, len(settings.Clients))
	for _, ck := range settings.Clients {
		if ck.Key == "" && settings.Method != 0 {
			continue
		}
		cfg := config.DefaultServerConfig()
		cfg.LogLevel = "ERROR"
		cfg.Domain = []string{domain}
		cfg.DataEncryptionMethod = settings.Method
		codec, err := security.NewCodec(settings.Method, ck.Key)
		if err != nil {
			continue
		}
		server := udpserver.New(cfg, log, codec)
		servers = append(servers, server)
		names = append(names, ck.Name)
	}
	if len(servers) == 0 && settings.Method == 0 {
		// Keyless mode: one engine with an empty key, so the tunnel works
		// without any client keys at all.
		cfg := config.DefaultServerConfig()
		cfg.LogLevel = "ERROR"
		cfg.Domain = []string{domain}
		cfg.DataEncryptionMethod = settings.Method
		codec, err := security.NewCodec(settings.Method, "")
		if err != nil {
			return nil, fmt.Errorf("masterdnsvpn: no usable server key: %w", err)
		}
		servers = append(servers, udpserver.New(cfg, log, codec))
		names = append(names, "")
	}
	cancel, done := startServersBackground(servers)
	return &Server{servers: servers, names: names, cancel: cancel, done: done}, nil
}

// startServersBackground starts every upstream server instance's
// background workers and returns a single cancel/done pair that stops
// them all. Each instance runs its own workers (session cleanup, etc.).
func startServersBackground(servers []*udpserver.Server) (context.CancelFunc, <-chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var wg sync.WaitGroup
	for _, srv := range servers {
		_, srvDone := srv.StartBackground(ctx)
		wg.Add(1)
		go func(d <-chan struct{}) {
			defer wg.Done()
			<-d
		}(srvDone)
	}
	go func() {
		wg.Wait()
		close(done)
	}()
	return cancel, done
}

// HandlePacket feeds one raw DNS packet to the upstream server engines
// and returns the raw DNS response packet (or nil when every engine drops
// the packet). The returned bytes are owned by the caller.
func (s *Server) HandlePacket(packet []byte) []byte {
	resp, _ := s.HandlePacketWithClient(packet)
	return resp
}

// HandlePacketWithClient is HandlePacket plus the name of the client whose
// key decrypted the frame (the panel email, "" when no engine gave a VPN
// answer). The caller uses it to attribute the packet to one client for
// traffic accounting: the tunneled traffic itself is forwarded by the
// upstream engine directly, bypassing Xray's dispatcher, so Xray never
// sees it — the DNS carrier bytes (request + response) are what is
// counted, which upper-bounds the tunneled payload.
func (s *Server) HandlePacketWithClient(packet []byte) ([]byte, string) {
	if s == nil || len(s.servers) == 0 {
		return nil, ""
	}
	var first []byte
	for i, srv := range s.servers {
		resp := srv.HandlePacket(packet)
		if len(resp) == 0 {
			continue
		}
		if isVPNAnswer(resp) {
			return resp, s.names[i]
		}
		if first == nil {
			first = resp
		}
	}
	return first, ""
}

// isVPNAnswer reports whether a raw DNS response carries answer records:
// a real tunnel (VPN) answer is TXT records in the answer section, while
// the engine's NoData/NameError/FormatError replies have ANCount == 0.
func isVPNAnswer(resp []byte) bool {
	if len(resp) < 12 {
		return false
	}
	return resp[6] != 0 || resp[7] != 0
}

// Close stops all upstream server background workers. It is safe to call
// more than once.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	s.once.Do(func() { s.cancel() })
	select {
	case <-s.done:
		return nil
	case <-time.After(5 * time.Second):
		return errors.New("masterdnsvpn: timed out stopping server")
	}
}
