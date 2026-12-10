package masterdns

import "testing"

func TestSettingsFromInboundConfig(t *testing.T) {
	cfg := &InboundConfig{
		Domain: "mdns-1.example.com.",
		Method: 5,
		Clients: []*ClientConfig{
			{Name: "alice", Key: []byte("alice-client-key-material-0001")},
		},
	}
	settings, err := settingsFromInboundConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if settings.Domain != "mdns-1.example.com" {
		t.Fatalf("domain normalization: %q", settings.Domain)
	}
	if settings.Method != 5 || len(settings.Clients) != 1 || settings.Clients[0].Key != "alice-client-key-material-0001" {
		t.Fatalf("unexpected security settings: %#v", settings)
	}
}

// No inbound-level key exists anymore: a config with no client keys is
// valid (the bridge runs with no engines for method != 0) so an inbound
// created before its first client never breaks Xray startup.
func TestSettingsFromInboundConfigAllowsNoClientKeys(t *testing.T) {
	settings, err := settingsFromInboundConfig(&InboundConfig{
		Domain: "example.com",
		Method: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(settings.Clients) != 0 {
		t.Fatalf("expected no clients, got %#v", settings.Clients)
	}
}

func TestSettingsFromInboundConfigRejectsBadMethod(t *testing.T) {
	_, err := settingsFromInboundConfig(&InboundConfig{
		Domain: "example.com",
		Method: 6,
	})
	if err == nil {
		t.Fatal("expected method validation error")
	}
}

func TestSettingsFromInboundConfigRejectsBadDomain(t *testing.T) {
	_, err := settingsFromInboundConfig(&InboundConfig{
		Domain: "",
		Method: 5,
	})
	if err == nil {
		t.Fatal("expected domain validation error")
	}
}
