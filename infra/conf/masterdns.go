package conf

import (
	"fmt"
	"strings"

	"github.com/xtls/xray-core/proxy/masterdns"
	"google.golang.org/protobuf/proto"
)

// MasterDNSConfig is the JSON settings shape accepted by
// {"protocol":"masterdns","settings":{...}}.
type MasterDNSConfig struct {
	Domain             string   `json:"domain"`
	Key                string   `json:"key"`
	Method             int      `json:"method"`
	Resolvers          []string `json:"resolvers"`
	MaxActiveResolvers uint32   `json:"maxActiveResolvers"`
}

func (c *MasterDNSConfig) Build() (proto.Message, error) {
	if c == nil {
		return nil, fmt.Errorf("masterdns: missing settings")
	}
	domain := strings.TrimSuffix(strings.TrimSpace(c.Domain), ".")
	if domain == "" {
		return nil, fmt.Errorf("masterdns: domain is required")
	}
	if c.Method < 0 || c.Method > 5 {
		return nil, fmt.Errorf("masterdns: method must be between 0 and 5")
	}
	if c.Method != 0 && c.Key == "" {
		return nil, fmt.Errorf("masterdns: key is required for the selected encryption method")
	}
	if len(c.Resolvers) == 0 {
		return nil, fmt.Errorf("masterdns: at least one resolver is required")
	}
	return &masterdns.Config{
		Domain:             domain,
		Key:                []byte(c.Key),
		Method:             uint32(c.Method),
		Resolvers:          append([]string(nil), c.Resolvers...),
		MaxActiveResolvers: c.MaxActiveResolvers,
	}, nil
}
