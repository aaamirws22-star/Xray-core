package masterdns

import "testing"

func TestNormalizeResolvers(t *testing.T) {
	got, err := normalizeResolvers([]string{"1.1.1.1", "1.1.1.1:53", "[2606:4700:4700::1111]:5353"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "1.1.1.1:53" || got[1] != "[2606:4700:4700::1111]:5353" {
		t.Fatalf("unexpected normalized resolvers: %#v", got)
	}
}

func TestSettingsFromConfigDefaultsAndClamp(t *testing.T) {
	cfg := &Config{
		Domain:    "mdns-1.example.com.",
		Key:       []byte("the raw source-compatible key"),
		Method:    5,
		Resolvers: []string{"1.1.1.1", "8.8.8.8"},
	}
	settings, err := settingsFromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if settings.Domain != "mdns-1.example.com" {
		t.Fatalf("domain normalization: %q", settings.Domain)
	}
	if settings.Method != 5 || settings.Key != string(cfg.Key) {
		t.Fatalf("unexpected security settings: %#v", settings)
	}
	if settings.MaxActiveResolvers != 2 {
		t.Fatalf("max active resolvers = %d, want 2", settings.MaxActiveResolvers)
	}
}

func TestSettingsRejectInvalidResolver(t *testing.T) {
	_, err := settingsFromConfig(&Config{
		Domain: "example.com", Key: []byte("secret"), Method: 5,
		Resolvers: []string{"resolver.invalid:53"},
	})
	if err == nil {
		t.Fatal("expected resolver validation error")
	}
}
