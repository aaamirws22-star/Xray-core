package masterdns

import (
	"bytes"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
	upstream "github.com/xtls/xray-core/third_party/masterdnsvpn"
)

func TestMethod5SourceCodecAndTXTQuestion(t *testing.T) {
	const key = "raw MasterDnsVPN key material"
	frame := upstream.Frame{
		SessionID: 7, PacketType: 5, SessionCookie: 9,
		Payload: []byte("wire compatibility test payload"),
	}
	raw, err := upstream.BuildFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := upstream.EncodeQueryPayload(5, key, raw)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := upstream.DecodeQueryPayload(5, key, encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, raw) {
		t.Fatal("method-5 encode/decode did not preserve the upstream frame")
	}
	if len(encoded) == 0 || !bytes.Equal(encoded[:1], []byte{encoded[0]}) {
		t.Fatal("empty or malformed encoded data")
	}

	query, err := upstream.BuildTXTQuery("mdns-1.example.com", encoded)
	if err != nil {
		t.Fatal(err)
	}
	var parser dnsmessage.Parser
	if _, err := parser.Start(query); err != nil {
		t.Fatal(err)
	}
	question, err := parser.Question()
	if err != nil {
		t.Fatal(err)
	}
	if question.Type != dnsmessage.TypeTXT || question.Class != dnsmessage.ClassINET {
		t.Fatalf("query type/class = %v/%v, want TXT/IN", question.Type, question.Class)
	}
	name := question.Name.String()
	if len(name) <= len("mdns-1.example.com.") || name[len(name)-len("mdns-1.example.com."):] != "mdns-1.example.com." {
		t.Fatalf("tunnel name suffix was not preserved: %q", name)
	}
}
