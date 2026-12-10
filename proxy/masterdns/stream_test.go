package masterdns

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestSOCKSUDPTransportEncapsulatesAndDecapsulatesDNS(t *testing.T) {
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := net.DialUDP("udp", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))

	transport := &socksUDPTransport{conn: client, destination: "1.1.1.1", port: 53}
	query := []byte{1, 2, 3, 4}
	if n, err := transport.Write(query); err != nil || n != len(query) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	request := make([]byte, 128)
	n, peer, err := server.ReadFromUDP(request)
	if err != nil {
		t.Fatal(err)
	}
	wantPrefix := []byte{0, 0, 0, 1, 1, 1, 1, 1, 0, 53}
	if !bytes.Equal(request[:10], wantPrefix) || !bytes.Equal(request[10:n], query) {
		t.Fatalf("unexpected SOCKS UDP request: %v", request[:n])
	}

	response := []byte{9, 8, 7}
	wireReply := append([]byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 53}, response...)
	if _, err := server.WriteToUDP(wireReply, peer); err != nil {
		t.Fatal(err)
	}
	decoded := make([]byte, 32)
	n, err = transport.Read(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded[:n], response) {
		t.Fatalf("decoded reply = %v, want %v", decoded[:n], response)
	}
}
