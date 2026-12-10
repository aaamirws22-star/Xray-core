package masterdnsvpn

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

// OpenDNSUDP opens the upstream client's SOCKS5 UDP-associate path for DNS
// port 53. The original client deliberately rejects SOCKS UDP destinations on
// every other port; this adapter preserves that restriction.
func (t *Tunnel) OpenDNSUDP(ctx context.Context, target string, port uint16) (*net.UDPConn, net.Conn, error) {
	if port != 53 {
		return nil, nil, fmt.Errorf("masterdnsvpn: upstream SOCKS UDP path supports DNS destination port 53 only (got %d)", port)
	}
	if err := t.WaitReady(ctx); err != nil {
		return nil, nil, err
	}
	local, peer := net.Pipe()
	go t.client.HandleSOCKS5(ctx, peer)
	fail := func(err error) (*net.UDPConn, net.Conn, error) {
		_ = local.Close()
		_ = peer.Close()
		return nil, nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = local.SetDeadline(deadline)
	} else {
		_ = local.SetDeadline(time.Now().Add(10 * time.Second))
	}
	if _, err := local.Write([]byte{5, 1, 0}); err != nil {
		return fail(fmt.Errorf("masterdnsvpn: SOCKS UDP method negotiation: %w", err))
	}
	var greeting [2]byte
	if _, err := io.ReadFull(local, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
		if err == nil {
			err = fmt.Errorf("unexpected SOCKS method response %v", greeting)
		}
		return fail(fmt.Errorf("masterdnsvpn: SOCKS UDP method response: %w", err))
	}
	request, err := socksUDPAssociateRequest(target, port)
	if err != nil {
		return fail(err)
	}
	if _, err := local.Write(request); err != nil {
		return fail(fmt.Errorf("masterdnsvpn: SOCKS UDP ASSOCIATE request: %w", err))
	}
	var reply [4]byte
	if _, err := io.ReadFull(local, reply[:]); err != nil {
		return fail(fmt.Errorf("masterdnsvpn: SOCKS UDP ASSOCIATE response: %w", err))
	}
	if reply[0] != 5 || reply[1] != 0 {
		return fail(fmt.Errorf("masterdnsvpn: SOCKS UDP ASSOCIATE failed (reply=%d)", reply[1]))
	}
	var relayHost string
	switch reply[3] {
	case 1:
		var a [4]byte
		if _, err := io.ReadFull(local, a[:]); err != nil {
			return fail(err)
		}
		relayHost = net.IP(a[:]).String()
	case 4:
		var a [16]byte
		if _, err := io.ReadFull(local, a[:]); err != nil {
			return fail(err)
		}
		relayHost = net.IP(a[:]).String()
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(local, n[:]); err != nil {
			return fail(err)
		}
		a := make([]byte, int(n[0]))
		if _, err := io.ReadFull(local, a); err != nil {
			return fail(err)
		}
		relayHost = string(a)
	default:
		return fail(fmt.Errorf("masterdnsvpn: invalid SOCKS relay address type %d", reply[3]))
	}
	var p [2]byte
	if _, err := io.ReadFull(local, p[:]); err != nil {
		return fail(err)
	}
	relayPort := int(binary.BigEndian.Uint16(p[:]))
	if relayPort == 0 {
		return fail(fmt.Errorf("masterdnsvpn: upstream returned zero UDP relay port"))
	}
	// The upstream binds the app-side UDP relay to 0.0.0.0 and returns that
	// wildcard address. Route locally to loopback while retaining the port.
	if ip := net.ParseIP(relayHost); ip == nil || ip.IsUnspecified() {
		relayHost = "127.0.0.1"
	}
	remote, err := net.ResolveUDPAddr("udp", net.JoinHostPort(relayHost, fmt.Sprint(relayPort)))
	if err != nil {
		return fail(fmt.Errorf("masterdnsvpn: resolve UDP relay: %w", err))
	}
	udp, err := net.DialUDP("udp", nil, remote)
	if err != nil {
		return fail(fmt.Errorf("masterdnsvpn: dial UDP relay: %w", err))
	}
	_ = local.SetDeadline(time.Time{})
	go func() {
		select {
		case <-ctx.Done():
			_ = udp.Close()
			_ = local.Close()
		case <-t.done:
			_ = udp.Close()
			_ = local.Close()
		}
	}()
	return udp, local, nil
}

func socksUDPAssociateRequest(target string, port uint16) ([]byte, error) {
	request := []byte{5, 3, 0}
	if ip := net.ParseIP(target); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			request = append(request, 1)
			request = append(request, ip4...)
		} else {
			request = append(request, 4)
			request = append(request, ip.To16()...)
		}
	} else {
		if len(target) == 0 || len(target) > 255 {
			return nil, fmt.Errorf("masterdnsvpn: invalid DNS destination domain length %d", len(target))
		}
		request = append(request, 3, byte(len(target)))
		request = append(request, target...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	return append(request, p[:]...), nil
}
