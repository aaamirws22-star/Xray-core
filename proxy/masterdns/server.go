package masterdns

import (
	"fmt"
	"strings"

	upstream "github.com/xtls/xray-core/third_party/masterdnsvpn"
)

// settingsFromInboundConfig validates the inbound settings and converts them
// to the upstream server bridge settings. There is no inbound-level key:
// each client carries its own key, and the bridge runs one upstream server
// instance per client key. A config with no client keys is valid (the
// bridge runs with no engines for method != 0, or one keyless engine for
// method 0) so an inbound created before its first client never breaks
// Xray startup.
func settingsFromInboundConfig(cfg *InboundConfig) (upstream.ServerSettings, error) {
	if cfg == nil {
		return upstream.ServerSettings{}, fmt.Errorf("masterdns: inbound settings are required")
	}
	domain := strings.TrimSuffix(strings.TrimSpace(cfg.GetDomain()), ".")
	if err := validateDomain(domain); err != nil {
		return upstream.ServerSettings{}, err
	}
	method := cfg.GetMethod()
	if method > 5 {
		return upstream.ServerSettings{}, fmt.Errorf("masterdns: encryption method must be between 0 and 5, got %d", method)
	}
	clients := make([]upstream.ClientKey, 0, len(cfg.GetClients()))
	for _, c := range cfg.GetClients() {
		if c == nil {
			continue
		}
		// An empty per-client key is skipped by the bridge (method != 0);
		// it is kept here only so the bridge can apply that rule.
		clients = append(clients, upstream.ClientKey{Name: c.GetName(), Key: string(c.GetKey())})
	}
	return upstream.ServerSettings{
		Domain:  domain,
		Method:  int(method),
		Clients: clients,
	}, nil
}
