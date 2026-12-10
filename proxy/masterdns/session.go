package masterdns

import (
	"context"
	"fmt"
	"net"
	"sync"

	upstream "github.com/xtls/xray-core/third_party/masterdnsvpn"
)

type session struct {
	tunnel *upstream.Tunnel
	once   sync.Once
}

func newSession(cfg *Config) (*session, error) {
	settings, err := settingsFromConfig(cfg)
	if err != nil {
		return nil, err
	}
	tunnel, err := upstream.New(settings)
	if err != nil {
		return nil, fmt.Errorf("masterdns: initialize client runtime: %w", err)
	}
	return &session{tunnel: tunnel}, nil
}

func (s *session) openStream(ctx context.Context, destination string, port uint16) (net.Conn, error) {
	if s == nil || s.tunnel == nil {
		return nil, fmt.Errorf("masterdns: session is closed")
	}
	return s.tunnel.DialStream(ctx, destination, port)
}

func (s *session) openDNSUDP(ctx context.Context, destination string, port uint16) (*net.UDPConn, net.Conn, error) {
	if s == nil || s.tunnel == nil {
		return nil, nil, fmt.Errorf("masterdns: session is closed")
	}
	return s.tunnel.OpenDNSUDP(ctx, destination, port)
}

func (s *session) close() error {
	if s == nil || s.tunnel == nil {
		return nil
	}
	var err error
	s.once.Do(func() { err = s.tunnel.Close() })
	return err
}
