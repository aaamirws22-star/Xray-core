package masterdns

import (
	"context"
	"fmt"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	xsession "github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
)

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(_ context.Context, raw interface{}) (interface{}, error) {
		cfg, ok := raw.(*Config)
		if !ok {
			return nil, fmt.Errorf("masterdns: unexpected config type %T", raw)
		}
		return New(cfg)
	}))
}

// Handler is the MasterDnsVPN Xray outbound. A single upstream MasterDnsVPN
// client/runtime is shared across Xray flows; its native ARQ/session machinery
// is responsible for packet framing, resolver selection, retransmission and
// response reassembly.
type Handler struct {
	session *session
	once    sync.Once
}

var _ proxy.Outbound = (*Handler)(nil)

// New constructs an outbound and starts its single shared upstream client
// runtime. Network session establishment is lazy from Process via WaitReady.
func New(cfg *Config) (*Handler, error) {
	s, err := newSession(cfg)
	if err != nil {
		return nil, err
	}
	return &Handler{session: s}, nil
}

// Process implements proxy.Outbound. MasterDnsVPN's original client uses its
// configured UDP resolvers directly. dialer is not used, which is intentional:
// the protocol does not dial the Xray destination as a transport peer.
func (h *Handler) Process(ctx context.Context, link *transport.Link, _ internet.Dialer) error {
	if h == nil || h.session == nil {
		return fmt.Errorf("masterdns: outbound is closed")
	}
	outbounds := xsession.OutboundsFromContext(ctx)
	if len(outbounds) == 0 || outbounds[len(outbounds)-1] == nil {
		return fmt.Errorf("masterdns: outbound destination missing")
	}
	target := outbounds[len(outbounds)-1].Target
	if !target.IsValid() {
		return fmt.Errorf("masterdns: invalid outbound destination")
	}
	address := target.Address.String()
	port := target.Port.Value()

	switch target.Network {
	case net.Network_TCP:
		conn, err := h.session.openStream(ctx, address, uint16(port))
		if err != nil {
			return fmt.Errorf("masterdns: open TCP stream to %s:%d: %w", address, port, err)
		}
		return copyStream(ctx, link, conn)
	case net.Network_UDP:
		udp, control, err := h.session.openDNSUDP(ctx, address, uint16(port))
		if err != nil {
			return err
		}
		return copyDNSDatagrams(ctx, link, udp, control, address, uint16(port))
	default:
		return fmt.Errorf("masterdns: unsupported Xray network %s", target.Network)
	}
}

// Close implements common.Closable and stops the shared MasterDnsVPN runtime.
func (h *Handler) Close() error {
	if h == nil {
		return nil
	}
	var err error
	h.once.Do(func() { err = h.session.close() })
	return err
}
