package conf

import (
	"testing"

	"github.com/xtls/xray-core/proxy/masterdns"
)

func TestMasterDNSInboundConfigBuild(t *testing.T) {
	config := &MasterDNSInboundConfig{Domain: "mdns-1.example.com", Method: 5}
	message, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	settings, ok := message.(*masterdns.InboundConfig)
	if !ok {
		t.Fatalf("expected *masterdns.InboundConfig, got %T", message)
	}
	if settings.Domain != "mdns-1.example.com" || settings.Method != 5 {
		t.Fatalf("unexpected inbound settings: %#v", settings)
	}
	if len(settings.Clients) != 0 {
		t.Fatalf("expected no clients, got %#v", settings.Clients)
	}
}

// No inbound-level key exists anymore: a config with no client keys builds
// fine (the bridge runs with no engines for method != 0) so creating an
// inbound before its first client never breaks Xray startup.
func TestMasterDNSInboundConfigBuildAllowsNoClientKeys(t *testing.T) {
	config := &MasterDNSInboundConfig{Domain: "mdns-1.example.com", Method: 5}
	if _, err := config.Build(); err != nil {
		t.Fatal(err)
	}
}

func TestMasterDNSInboundConfigBuildRejectsInvalidDomain(t *testing.T) {
	_, err := (&MasterDNSInboundConfig{Method: 5}).Build()
	if err == nil {
		t.Fatal("expected missing-domain validation error")
	}
}

func TestMasterDNSInboundConfigBuildRejectsInvalidMethod(t *testing.T) {
	_, err := (&MasterDNSInboundConfig{Domain: "mdns-1.example.com", Method: 6}).Build()
	if err == nil {
		t.Fatal("expected invalid-method validation error")
	}
}

func TestMasterDNSInboundLoaderMapping(t *testing.T) {
	raw, err := inboundConfigLoader.LoadWithID([]byte(`{
		"domain":"mdns-1.example.com",
		"method":5
	}`), "masterdns")
	if err != nil {
		t.Fatal(err)
	}
	message, err := raw.(Buildable).Build()
	if err != nil {
		t.Fatal(err)
	}
	if got := message.(*masterdns.InboundConfig); got.Method != 5 || got.Domain != "mdns-1.example.com" {
		t.Fatalf("unexpected loader output: %v", got)
	}
}

// A stray inbound-level "key" in an old config.json must be ignored by the
// loader (unknown JSON fields are dropped), never reaching the core.
func TestMasterDNSInboundLoaderIgnoresStrayKey(t *testing.T) {
	raw, err := inboundConfigLoader.LoadWithID([]byte(`{
		"domain":"mdns-1.example.com",
		"key":"stale-inbound-key",
		"method":5
	}`), "masterdns")
	if err != nil {
		t.Fatal(err)
	}
	message, err := raw.(Buildable).Build()
	if err != nil {
		t.Fatal(err)
	}
	if got := message.(*masterdns.InboundConfig); got.Method != 5 || got.Domain != "mdns-1.example.com" {
		t.Fatalf("unexpected loader output: %v", got)
	}
}

func TestMasterDNSInboundConfigBuildClients(t *testing.T) {
	config := &MasterDNSInboundConfig{
		Domain: "mdns-1.example.com",
		Method: 5,
		Clients: []MasterDNSInboundClientConfig{
			{Email: "alice", Password: "alice-client-key-material-0001"},
			{Name: "bob", Key: "bob-client-key-material-0002"},
			{Email: "empty-key", Password: ""},
		},
	}
	message, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	settings, ok := message.(*masterdns.InboundConfig)
	if !ok {
		t.Fatalf("expected *masterdns.InboundConfig, got %T", message)
	}
	if len(settings.Clients) != 2 {
		t.Fatalf("clients = %d, want 2 (empty-key entry skipped)", len(settings.Clients))
	}
	if settings.Clients[0].Name != "alice" || string(settings.Clients[0].Key) != "alice-client-key-material-0001" {
		t.Fatalf("client 0 = %#v, want alice/alice-key", settings.Clients[0])
	}
	if settings.Clients[1].Name != "bob" || string(settings.Clients[1].Key) != "bob-client-key-material-0002" {
		t.Fatalf("client 1 = %#v, want bob/bob-key", settings.Clients[1])
	}
}
