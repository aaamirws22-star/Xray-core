package masterdns

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	upstream "github.com/xtls/xray-core/third_party/masterdnsvpn"
)

const defaultMaxActiveResolvers = 64

func settingsFromConfig(cfg *Config) (upstream.Settings, error) {
	if cfg == nil {
		return upstream.Settings{}, fmt.Errorf("masterdns: settings are required")
	}
	domain := strings.TrimSuffix(strings.TrimSpace(cfg.GetDomain()), ".")
	if err := validateDomain(domain); err != nil {
		return upstream.Settings{}, err
	}
	method := cfg.GetMethod()
	if method > 5 {
		return upstream.Settings{}, fmt.Errorf("masterdns: encryption method must be between 0 and 5, got %d", method)
	}
	key := string(cfg.GetKey())
	if method != 0 && len(key) == 0 {
		return upstream.Settings{}, fmt.Errorf("masterdns: key is required for encryption method %d", method)
	}
	resolvers, err := normalizeResolvers(cfg.GetResolvers())
	if err != nil {
		return upstream.Settings{}, err
	}
	maxActive := int(cfg.GetMaxActiveResolvers())
	if maxActive == 0 {
		maxActive = min(defaultMaxActiveResolvers, len(resolvers))
	}
	if maxActive < 1 {
		return upstream.Settings{}, fmt.Errorf("masterdns: maxActiveResolvers must be positive")
	}
	if maxActive > len(resolvers) {
		maxActive = len(resolvers)
	}
	return upstream.Settings{
		Domain: domain, Key: key, Method: int(method),
		Resolvers: resolvers, MaxActiveResolvers: maxActive,
	}, nil
}

func normalizeResolvers(input []string) ([]string, error) {
	if len(input) == 0 {
		return nil, fmt.Errorf("masterdns: at least one resolver is required")
	}
	out := make([]string, 0, len(input))
	seen := make(map[string]struct{}, len(input))
	for i, raw := range input {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return nil, fmt.Errorf("masterdns: resolver %d is empty", i)
		}
		host, portText, err := net.SplitHostPort(raw)
		if err != nil {
			if ip := net.ParseIP(strings.Trim(raw, "[]")); ip != nil {
				raw = net.JoinHostPort(ip.String(), "53")
			} else {
				return nil, fmt.Errorf("masterdns: resolver %d must be an IP literal or host:port: %w", i, err)
			}
		} else {
			ip := net.ParseIP(strings.Trim(host, "[]"))
			if ip == nil {
				return nil, fmt.Errorf("masterdns: resolver %d host %q must be an IP literal", i, host)
			}
			port, err := strconv.Atoi(portText)
			if err != nil || port < 1 || port > 65535 {
				return nil, fmt.Errorf("masterdns: resolver %d has invalid port %q", i, portText)
			}
			raw = net.JoinHostPort(ip.String(), strconv.Itoa(port))
		}
		if _, ok := seen[raw]; ok {
			continue
		}
		seen[raw] = struct{}{}
		out = append(out, raw)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("masterdns: resolver list contains no usable endpoints")
	}
	return out, nil
}

func validateDomain(domain string) error {
	if domain == "" || len(domain) > 253 {
		return fmt.Errorf("masterdns: domain must contain 1..253 characters")
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("masterdns: invalid DNS label %q", label)
		}
		for i := range len(label) {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return fmt.Errorf("masterdns: invalid character in DNS label %q", label)
			}
		}
	}
	return nil
}
