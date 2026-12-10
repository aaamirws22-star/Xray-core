package masterdns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/xtls/xray-core/common/buf"
	dnsio "github.com/xtls/xray-core/common/protocol/dns"
	"github.com/xtls/xray-core/transport"
)

type closeWriter interface {
	CloseWrite() error
}

type socksUDPTransport struct {
	conn        *net.UDPConn
	destination string
	port        uint16
}

// Write adds the SOCKS5 UDP header consumed by MasterDnsVPN's original UDP
// associate handler. The response parser strips the same RFC 1928 envelope.
func (c *socksUDPTransport) Write(payload []byte) (int, error) {
	frame, err := socksUDPFrame(c.destination, c.port, payload)
	if err != nil {
		return 0, err
	}
	if _, err := c.conn.Write(frame); err != nil {
		return 0, err
	}
	return len(payload), nil
}

func (c *socksUDPTransport) Read(dst []byte) (int, error) {
	frame := make([]byte, 65535)
	n, err := c.conn.Read(frame)
	if err != nil {
		return 0, err
	}
	if n < 4 || frame[0] != 0 || frame[1] != 0 || frame[2] != 0 {
		return 0, fmt.Errorf("masterdns: malformed SOCKS5 UDP response header")
	}
	offset := 4
	switch frame[3] {
	case 1:
		offset += 4
	case 4:
		offset += 16
	case 3:
		if n < offset+1 {
			return 0, fmt.Errorf("masterdns: truncated SOCKS5 UDP domain response")
		}
		offset += 1 + int(frame[offset])
	default:
		return 0, fmt.Errorf("masterdns: unsupported SOCKS5 UDP response address type %d", frame[3])
	}
	offset += 2 // source port
	if offset > n {
		return 0, fmt.Errorf("masterdns: truncated SOCKS5 UDP response address")
	}
	payload := frame[offset:n]
	if len(payload) > len(dst) {
		return 0, fmt.Errorf("masterdns: UDP response buffer too small: %d < %d", len(dst), len(payload))
	}
	return copy(dst, payload), nil
}

func socksUDPFrame(destination string, port uint16, payload []byte) ([]byte, error) {
	frame := []byte{0, 0, 0}
	if ip := net.ParseIP(strings.Trim(destination, "[]")); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			frame = append(frame, 1)
			frame = append(frame, ip4...)
		} else {
			frame = append(frame, 4)
			frame = append(frame, ip.To16()...)
		}
	} else {
		if len(destination) == 0 || len(destination) > 255 {
			return nil, fmt.Errorf("masterdns: invalid UDP destination domain length %d", len(destination))
		}
		frame = append(frame, 3, byte(len(destination)))
		frame = append(frame, destination...)
	}
	frame = append(frame, byte(port>>8), byte(port))
	return append(frame, payload...), nil
}

func copyDNSDatagrams(ctx context.Context, link *transport.Link, udp *net.UDPConn, control net.Conn, destination string, port uint16) error {
	defer udp.Close()
	defer control.Close()
	packetConn := &socksUDPTransport{conn: udp, destination: destination, port: port}
	requestReader := &dnsio.UDPReader{Reader: link.Reader}
	requestWriter := &dnsio.UDPWriter{Writer: buf.NewWriter(packetConn)}
	responseReader := &dnsio.UDPReader{Reader: buf.NewPacketReader(packetConn)}
	responseWriter := &dnsio.UDPWriter{Writer: link.Writer}

	done := make(chan error, 2)
	go func() {
		for {
			message, err := requestReader.ReadMessage()
			if err != nil {
				done <- err
				return
			}
			if err = requestWriter.WriteMessage(message); err != nil {
				done <- err
				return
			}
		}
	}()
	go func() {
		for {
			message, err := responseReader.ReadMessage()
			if err != nil {
				done <- err
				return
			}
			if err = responseWriter.WriteMessage(message); err != nil {
				done <- err
				return
			}
		}
	}()
	select {
	case err := <-done:
		if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// copyStream bridges an Xray byte stream to the client-owned MasterDnsVPN
// stream. It preserves TCP half-close when the underlying adapter supports it.
func copyStream(ctx context.Context, link *transport.Link, conn net.Conn) error {
	defer conn.Close()
	upDone := make(chan error, 1)
	downDone := make(chan error, 1)
	go func() {
		err := buf.Copy(link.Reader, buf.NewWriter(conn))
		if cw, ok := conn.(closeWriter); ok {
			if closeErr := cw.CloseWrite(); err == nil && closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
				err = closeErr
			}
		}
		upDone <- err
	}()
	go func() {
		downDone <- buf.Copy(buf.NewReader(conn), link.Writer)
	}()

	upFinished := false
	for {
		if upFinished {
			select {
			case err := <-downDone:
				if err != nil && !errors.Is(err, io.EOF) {
					return err
				}
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		select {
		case err := <-upDone:
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			upFinished = true
		case err := <-downDone:
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
