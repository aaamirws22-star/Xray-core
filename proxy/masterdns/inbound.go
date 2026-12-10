package masterdns

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	xsession "github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport/internet/stat"

	upstream "github.com/xtls/xray-core/third_party/masterdnsvpn"
)

func init() {
	common.Must(common.RegisterConfig((*InboundConfig)(nil), func(_ context.Context, raw interface{}) (interface{}, error) {
		cfg, ok := raw.(*InboundConfig)
		if !ok {
			return nil, fmt.Errorf("masterdns: unexpected inbound config type %T", raw)
		}
		return NewInbound(cfg)
	}))
}

// InboundHandler is the MasterDnsVPN Xray inbound (server side). A single
// upstream MasterDnsVPN server engine is shared across all inbound
// connections; its native session/ARQ machinery, frame parsing, decryption
// and TXT response building handle every tunnel packet. The Xray transport
// owns the listen socket (standard inbound "listen"/"port"); this handler
// only feeds DNS packets to the upstream engine and returns its responses.
type InboundHandler struct {
	server *upstream.Server
	once   sync.Once
}

var _ interface {
	Network() []net.Network
	Process(context.Context, net.Network, stat.Connection, routing.Dispatcher) error
} = (*InboundHandler)(nil)

// NewInbound constructs an inbound and starts its single shared upstream
// server engine (deferred workers + session cleanup, exactly as the
// standalone server's Run starts them, but without its own listeners).
func NewInbound(cfg *InboundConfig) (*InboundHandler, error) {
	settings, err := settingsFromInboundConfig(cfg)
	if err != nil {
		return nil, err
	}
	server, err := upstream.NewServer(settings)
	if err != nil {
		return nil, fmt.Errorf("masterdns: initialize server runtime: %w", err)
	}
	return &InboundHandler{server: server}, nil
}

// Network implements proxy.Inbound. DNS needs UDP (primary tunnel
// transport) and TCP (DNS-over-TCP for large/truncated responses).
func (h *InboundHandler) Network() []net.Network {
	return []net.Network{net.Network_UDP, net.Network_TCP}
}

// Process implements proxy.Inbound. dispatcher is not used, which is
// intentional: the upstream server engine forwards inner flows to their
// internet destinations directly, exactly like the standalone server. The
// protocol does not dispatch through Xray's routing/dispatcher.
//
// Per-client traffic: the bridge reports which client's key decrypted each
// frame, and the handler increments that client's
// user>>><email>>>>traffic>>>uplink/downlink counters directly (the same
// counter names the dispatcher uses, so the panel attributes the bytes to
// the client). The counted bytes are the DNS carrier bytes (request +
// response), which upper-bound the tunneled payload — the payload itself
// never flows through Xray. A traffic limit is therefore enforced
// conservatively. Counting is best-effort: when no stats manager is
// present (unit tests, embedded use), the tunnel still works and nothing
// is counted.
func (h *InboundHandler) Process(ctx context.Context, network net.Network, conn stat.Connection, _ routing.Dispatcher) error {
	if h == nil || h.server == nil {
		return fmt.Errorf("masterdns: inbound is closed")
	}
	inbound := xsession.InboundFromContext(ctx)
	if inbound != nil {
		inbound.Name = "masterdns"
		inbound.User = &protocol.MemoryUser{Level: 0}
	}
	var statsManager stats.Manager
	if inst := core.FromContext(ctx); inst != nil {
		if m, ok := inst.GetFeature(stats.ManagerType()).(stats.Manager); ok {
			statsManager = m
		}
	}
	switch network {
	case net.Network_UDP:
		return h.processUDP(conn, inbound, statsManager)
	case net.Network_TCP:
		return h.processTCP(conn, inbound, statsManager)
	default:
		return fmt.Errorf("masterdns: unsupported inbound network %s", network)
	}
}

// attributeTraffic increments one client's user traffic counters by the DNS
// carrier bytes of a single exchange. No-op when there is no stats manager
// or no identified client.
func attributeTraffic(mgr stats.Manager, email string, uplink, downlink int64) {
	if mgr == nil || email == "" {
		return
	}
	if c, err := mgr.GetOrRegisterCounter("user>>>" + email + ">>>traffic>>>uplink"); err == nil && c != nil {
		c.Add(uplink)
	}
	if c, err := mgr.GetOrRegisterCounter("user>>>" + email + ">>>traffic>>>downlink"); err == nil && c != nil {
		c.Add(downlink)
	}
}

// setSessionUser records the identified client on the session (following
// the shadowsocks pattern) so the access log and session show who the
// traffic belongs to. The stats counters above are the authoritative
// accounting; this is display only.
func setSessionUser(inbound *xsession.Inbound, email string) {
	if inbound == nil || email == "" {
		return
	}
	if inbound.User == nil || inbound.User.Email != email {
		inbound.User = &protocol.MemoryUser{Level: 0, Email: email}
	}
}

// processUDP feeds each UDP datagram (one DNS packet) to the upstream
// engine and writes each non-nil response back as one datagram. Packets
// are handled concurrently (the upstream engine is designed for concurrent
// workers); writes are serialized per connection.
func (h *InboundHandler) processUDP(conn stat.Connection, inbound *xsession.Inbound, statsManager stats.Manager) error {
	reader := buf.NewPacketReader(conn)
	var writeMu sync.Mutex
	for {
		mb, err := reader.ReadMultiBuffer()
		if err != nil {
			buf.ReleaseMulti(mb)
			if err == io.EOF {
				return nil
			}
			return err
		}
		for _, b := range mb {
			// Copy: the buffer is released below while the handler
			// goroutine may still be running.
			packet := append([]byte(nil), b.Bytes()...)
			go func() {
				response, client := h.server.HandlePacketWithClient(packet)
				if len(response) == 0 {
					return
				}
				attributeTraffic(statsManager, client, int64(len(packet)), int64(len(response)))
				writeMu.Lock()
				setSessionUser(inbound, client)
				_, _ = conn.Write(response)
				writeMu.Unlock()
			}()
		}
		buf.ReleaseMulti(mb)
	}
}

// processTCP handles DNS-over-TCP: each message is framed with a 2-byte
// big-endian length prefix (RFC 1035). The prefix is stripped before
// feeding the upstream engine and re-added to its response. Messages on
// one connection are handled sequentially to preserve ordering.
func (h *InboundHandler) processTCP(conn stat.Connection, inbound *xsession.Inbound, statsManager stats.Manager) error {
	defer conn.Close()
	var length [2]byte
	for {
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return nil
			}
			return err
		}
		size := int(binary.BigEndian.Uint16(length[:]))
		if size == 0 {
			continue
		}
		packet := make([]byte, size)
		if _, err := io.ReadFull(conn, packet); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return nil
			}
			return err
		}
		response, client := h.server.HandlePacketWithClient(packet)
		if len(response) == 0 {
			continue
		}
		attributeTraffic(statsManager, client, int64(len(packet)), int64(len(response)))
		setSessionUser(inbound, client)
		var outLen [2]byte
		binary.BigEndian.PutUint16(outLen[:], uint16(len(response)))
		if _, err := conn.Write(outLen[:]); err != nil {
			return err
		}
		if _, err := conn.Write(response); err != nil {
			return err
		}
	}
}

// Close implements common.Closable and stops the shared upstream server
// engine.
func (h *InboundHandler) Close() error {
	if h == nil {
		return nil
	}
	var err error
	h.once.Do(func() {
		err = h.server.Close()
	})
	return err
}
