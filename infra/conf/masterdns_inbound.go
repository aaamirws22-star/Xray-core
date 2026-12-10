package conf

import (
	"fmt"
	"strings"

	"github.com/xtls/xray-core/proxy/masterdns"
	"google.golang.org/protobuf/proto"
)

// MasterDNSInboundConfig is the JSON configuration for the MasterDnsVPN
// inbound (server side). It mirrors the outbound MasterDNSConfig, with
// the same domain/method settings and no resolver list (the server
// does not dial resolvers). Clients carry the panel's client shape
// (email/password) and/or the explicit name/key shape; either is accepted.
//
// There is NO inbound-level key: each client carries its own key, so a
// client can only connect with its own key and per-user traffic/expiry
// are managed on the client, never shared. A config with no client keys
// still builds (the bridge runs with no engines for method != 0, or one
// keyless engine for method 0) so creating an inbound before its first
// client never breaks Xray startup.
type MasterDNSInboundConfig struct {
	Domain  string                         `json:"domain"`
	Method  uint32                         `json:"method"`
	Clients []MasterDNSInboundClientConfig `json:"clients"`
}

// MasterDNSInboundClientConfig is one per-client key. The panel writes the
// standard client shape (email as the identifier, password as the key);
// name/key are accepted as explicit aliases.
type MasterDNSInboundClientConfig struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	Key      string `json:"key"`
	Password string `json:"password"`
}

func (c *MasterDNSInboundClientConfig) clientName() string {
	if c == nil {
		return ""
	}
	if c.Name != "" {
		return c.Name
	}
	return c.Email
}

func (c *MasterDNSInboundClientConfig) clientKey() string {
	if c == nil {
		return ""
	}
	if c.Key != "" {
		return c.Key
	}
	return c.Password
}

// Build implements the config builder interface.
func (c *MasterDNSInboundConfig) Build() (proto.Message, error) {
	if c == nil {
		return nil, fmt.Errorf("masterdns: inbound settings are required")
	}
	domain := strings.TrimSuffix(strings.TrimSpace(c.Domain), ".")
	if domain == "" {
		return nil, fmt.Errorf("masterdns: inbound domain is empty")
	}
	if c.Method > 5 {
		return nil, fmt.Errorf("masterdns: encryption method must be between 0 and 5, got %d", c.Method)
	}
	settings := &masterdns.InboundConfig{
		Domain: domain,
		Method: c.Method,
	}
	for _, cc := range c.Clients {
		if cc.clientKey() == "" {
			continue
		}
		settings.Clients = append(settings.Clients, &masterdns.ClientConfig{
			Name: cc.clientName(),
			Key:  []byte(cc.clientKey()),
		})
	}
	return settings, nil
}
