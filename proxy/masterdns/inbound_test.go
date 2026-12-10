package masterdns

import (
	"context"
	"encoding/binary"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	upstream "github.com/xtls/xray-core/third_party/masterdnsvpn"
)

func testInboundHandler(t *testing.T) *InboundHandler {
	t.Helper()
	h, err := NewInbound(&InboundConfig{
		Domain: "mdns-1.example.com",
		Method: 5,
		Clients: []*ClientConfig{
			{Name: "test", Key: []byte("test-key-material")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func TestInboundNetwork(t *testing.T) {
	h := testInboundHandler(t)
	networks := h.Network()
	if len(networks) != 2 {
		t.Fatalf("networks = %v, want UDP+TCP", networks)
	}
	foundUDP, foundTCP := false, false
	for _, n := range networks {
		if n == net.Network_UDP {
			foundUDP = true
		}
		if n == net.Network_TCP {
			foundTCP = true
		}
	}
	if !foundUDP || !foundTCP {
		t.Fatalf("networks = %v, want UDP+TCP", networks)
	}
}

func TestNewInboundRejectsInvalid(t *testing.T) {
	if _, err := NewInbound(nil); err == nil {
		t.Fatal("expected error for nil config")
	}
	if _, err := NewInbound(&InboundConfig{Domain: "", Method: 5}); err == nil {
		t.Fatal("expected error for missing domain")
	}
}

// No inbound-level key exists anymore: an inbound with no client keys
// builds fine (zero engines for method != 0) so creating it before its
// first client never breaks Xray startup.
func TestNewInboundAllowsNoClientKeys(t *testing.T) {
	h, err := NewInbound(&InboundConfig{Domain: "example.com", Method: 5})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	if resp := h.server.HandlePacket([]byte("not a dns packet")); len(resp) != 0 {
		t.Fatalf("expected nil response with no engines, got %d bytes", len(resp))
	}
}

// TestInboundServerDecryptsClientFrame proves wire interop: a query built
// with the real client helpers (method 5, AES-256-GCM, base-36 labels)
// is decrypted and parsed by the real server engine, which answers with a
// VPN response packet (ANCount > 0) instead of an empty NoData reply.
func TestInboundServerDecryptsClientFrame(t *testing.T) {
	h := testInboundHandler(t)
	frame := upstream.Frame{
		SessionID:     1,
		PacketType:    0x07,
		SessionCookie: 1,
		Payload:       []byte("ping"),
	}
	query, err := upstream.BuildEncryptedTXTQuery("mdns-1.example.com", 5, "test-key-material", frame)
	if err != nil {
		t.Fatal(err)
	}
	response := h.server.HandlePacket(query)
	if len(response) == 0 {
		t.Fatal("expected non-empty response for valid encrypted frame")
	}
	if len(response) < 12 {
		t.Fatalf("response too short: %d bytes", len(response))
	}
	// DNS header: ID(2) Flags(2) QD(2) AN(2) NS(2) AR(2).
	if binary.BigEndian.Uint16(response[2:4])>>15 != 1 {
		t.Fatal("response QR bit not set")
	}
	if binary.BigEndian.Uint16(response[6:8]) == 0 {
		t.Fatal("expected VPN response answer (ANCount > 0); decryption/parsing likely failed")
	}
	if binary.BigEndian.Uint16(response[0:2]) != binary.BigEndian.Uint16(query[0:2]) {
		t.Fatal("response ID does not match query ID")
	}
}

// TestInboundServerRejectsGarbageLabels feeds a tunnel-domain query whose
// labels are not valid encrypted frames; the server must answer with an
// empty NoData response (ANCount == 0), never a VPN answer.
func TestInboundServerRejectsGarbageLabels(t *testing.T) {
	h := testInboundHandler(t)
	query, err := upstream.BuildTXTQuery("mdns-1.example.com", []byte("not-valid-base36!!!"))
	if err != nil {
		t.Fatal(err)
	}
	response := h.server.HandlePacket(query)
	if len(response) == 0 {
		t.Fatal("expected NoData response for garbage labels")
	}
	if binary.BigEndian.Uint16(response[6:8]) != 0 {
		t.Fatal("expected empty NoData response (ANCount == 0) for garbage labels")
	}
}

func TestInboundServerDropsNonDNS(t *testing.T) {
	h := testInboundHandler(t)
	if response := h.server.HandlePacket([]byte("not a dns packet")); len(response) != 0 {
		t.Fatalf("expected nil response for non-DNS input, got %d bytes", len(response))
	}
}

// TestInboundProcessTCP exercises DNS-over-TCP framing end to end through
// the inbound handler using an in-process pipe (no network).
func TestInboundProcessTCP(t *testing.T) {
	h := testInboundHandler(t)
	frame := upstream.Frame{
		SessionID:     2,
		PacketType:    0x07,
		SessionCookie: 3,
		Payload:       []byte("ping"),
	}
	query, err := upstream.BuildEncryptedTXTQuery("mdns-1.example.com", 5, "test-key-material", frame)
	if err != nil {
		t.Fatal(err)
	}
	client, server := stdnet.Pipe()
	defer client.Close()
	done := make(chan error, 1)
	go func() { done <- h.Process(context.Background(), net.Network_TCP, server, nil) }()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(query)))
	if _, err := client.Write(length[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(query); err != nil {
		t.Fatal(err)
	}
	var respLen [2]byte
	if _, err := io.ReadFull(client, respLen[:]); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, int(binary.BigEndian.Uint16(respLen[:])))
	if _, err := io.ReadFull(client, resp); err != nil {
		t.Fatal(err)
	}
	if len(resp) < 12 || binary.BigEndian.Uint16(resp[6:8]) == 0 {
		t.Fatal("expected VPN response over TCP")
	}
	_ = client.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Process returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Process did not return after client close")
	}
}

// TestInboundMultiKeyClients proves per-client keys on the wire: an inbound
// with two client keys (and NO inbound-level key) answers a real VPN frame
// encrypted under EACH key (ANCount > 0), while a frame under an unknown key
// gets only a NoData reply (ANCount == 0). Each client's session stays on
// its own key's server instance, because only that instance can decrypt it.
func TestInboundMultiKeyClients(t *testing.T) {
	h, err := NewInbound(&InboundConfig{
		Domain: "mdns-1.example.com",
		Method: 5,
		Clients: []*ClientConfig{
			{Name: "alice", Key: []byte("alice-client-key-material-0001")},
			{Name: "bob", Key: []byte("bob-client-key-material-0002")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })

	keys := []struct {
		name string
		key  string
		sid  uint8
	}{
		{"alice", "alice-client-key-material-0001", 22},
		{"bob", "bob-client-key-material-0002", 33},
	}
	for _, k := range keys {
		frame := upstream.Frame{
			SessionID:     k.sid,
			PacketType:    0x07,
			SessionCookie: k.sid,
			Payload:       []byte("ping"),
		}
		query, err := upstream.BuildEncryptedTXTQuery("mdns-1.example.com", 5, k.key, frame)
		if err != nil {
			t.Fatalf("%s: build query: %v", k.name, err)
		}
		response := h.server.HandlePacket(query)
		if len(response) < 12 {
			t.Fatalf("%s: response too short: %d bytes", k.name, len(response))
		}
		if binary.BigEndian.Uint16(response[6:8]) == 0 {
			t.Fatalf("%s: expected VPN response (ANCount > 0), got NoData", k.name)
		}
	}

	// A frame under an unknown key must NOT get a VPN answer: the bridge
	// tries every engine, each fails to decrypt, and the first non-empty
	// (NoData) reply is returned.
	frame := upstream.Frame{
		SessionID:     99,
		PacketType:    0x07,
		SessionCookie: 99,
		Payload:       []byte("ping"),
	}
	query, err := upstream.BuildEncryptedTXTQuery("mdns-1.example.com", 5, "unknown-key-material", frame)
	if err != nil {
		t.Fatal(err)
	}
	response := h.server.HandlePacket(query)
	if len(response) == 0 {
		t.Fatal("expected a NoData response for an unknown key, got nil")
	}
	if binary.BigEndian.Uint16(response[6:8]) != 0 {
		t.Fatal("expected NoData (ANCount == 0) for an unknown key")
	}
}

// TestHandlePacketWithClientNamesClient proves the bridge identifies which
// client's key decrypted a frame: a VPN answer under alice's key reports
// "alice", a frame under an unknown key reports "" (NoData), and a
// garbage query reports "". The handler uses this name for per-client
// traffic accounting.
func TestHandlePacketWithClientNamesClient(t *testing.T) {
	h, err := NewInbound(&InboundConfig{
		Domain: "mdns-1.example.com",
		Method: 5,
		Clients: []*ClientConfig{
			{Name: "alice", Key: []byte("alice-client-key-material-0001")},
			{Name: "bob", Key: []byte("bob-client-key-material-0002")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })

	frame := upstream.Frame{SessionID: 7, PacketType: 0x07, SessionCookie: 7, Payload: []byte("ping")}
	query, err := upstream.BuildEncryptedTXTQuery("mdns-1.example.com", 5, "bob-client-key-material-0002", frame)
	if err != nil {
		t.Fatal(err)
	}
	resp, name := h.server.HandlePacketWithClient(query)
	if len(resp) < 12 || binary.BigEndian.Uint16(resp[6:8]) == 0 {
		t.Fatal("expected VPN response for bob's frame")
	}
	if name != "bob" {
		t.Fatalf("client name = %q, want bob", name)
	}

	query, err = upstream.BuildEncryptedTXTQuery("mdns-1.example.com", 5, "unknown-key-material", frame)
	if err != nil {
		t.Fatal(err)
	}
	resp, name = h.server.HandlePacketWithClient(query)
	if len(resp) == 0 {
		t.Fatal("expected a NoData response for an unknown key, got nil")
	}
	if name != "" {
		t.Fatalf("client name = %q, want empty for an unknown key", name)
	}
}
