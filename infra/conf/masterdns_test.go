package conf

import (
	"testing"

	"github.com/xtls/xray-core/proxy/masterdns"
)

func TestMasterDNSConfigBuild(t *testing.T) {
	cfg := &MasterDNSConfig{
		Domain: "mdns-1.example.com.", Key: "literal-key", Method: 5,
		Resolvers: []string{"1.1.1.1", "8.8.8.8"}, MaxActiveResolvers: 2,
	}
	message, err := cfg.Build()
	if err != nil {
		t.Fatal(err)
	}
	got := message.(*masterdns.Config)
	if got.Domain != "mdns-1.example.com" || string(got.Key) != "literal-key" || got.Method != 5 {
		t.Fatalf("unexpected generated config: %v", got)
	}
	if len(got.Resolvers) != 2 || got.MaxActiveResolvers != 2 {
		t.Fatalf("unexpected resolver settings: %v", got)
	}
}

func TestMasterDNSOutboundLoaderMapping(t *testing.T) {
	raw, err := outboundConfigLoader.LoadWithID([]byte(`{
		"domain":"mdns-1.example.com",
		"key":"literal-key",
		"method":5,
		"resolvers":["1.1.1.1","8.8.8.8"],
		"maxActiveResolvers":2
	}`), "masterdns")
	if err != nil {
		t.Fatal(err)
	}
	message, err := raw.(Buildable).Build()
	if err != nil {
		t.Fatal(err)
	}
	if got := message.(*masterdns.Config); got.Method != 5 || len(got.Resolvers) != 2 {
		t.Fatalf("unexpected loader output: %v", got)
	}
}

func TestMasterDNSConfigRejectsMissingKey(t *testing.T) {
	_, err := (&MasterDNSConfig{
		Domain: "example.com", Method: 5, Resolvers: []string{"1.1.1.1"},
	}).Build()
	if err == nil {
		t.Fatal("expected missing-key validation error")
	}
}
