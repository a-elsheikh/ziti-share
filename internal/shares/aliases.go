package shares

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/a-elsheikh/ziti-share/internal/tokens"
)

const maxAliases = 32

func normalizeHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func validDNSName(host string) bool {
	if len(host) > 253 || net.ParseIP(host) != nil {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func aliasMatches(alias, host string) bool {
	if strings.HasPrefix(alias, "*.") {
		return strings.HasSuffix(host, alias[1:])
	}
	if strings.HasSuffix(alias, ".*") {
		return strings.HasPrefix(host, alias[:len(alias)-1])
	}
	return alias == host
}

func (m *Manager) validateAliases(input []string, self *RuntimeShare) ([]string, error) {
	if len(input) > maxAliases {
		return nil, fmt.Errorf("at most %d aliases are allowed", maxAliases)
	}
	aliases := make([]string, 0, len(input))
	seen := make(map[string]bool)
	domain := normalizeHost(m.domain)
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, raw := range input {
		alias := normalizeHost(strings.TrimSpace(raw))
		base := strings.TrimSuffix(strings.TrimPrefix(alias, "*."), ".*")
		if !validDNSName(base) || strings.Count(alias, "*") > 1 {
			return nil, fmt.Errorf("invalid alias %q: use a hostname, *.example.com, or example.com.*", raw)
		}
		if aliasMatches(alias, domain) || (m.adminHost != "" && aliasMatches(alias, m.adminHost)) || base == domain || strings.HasSuffix(base, "."+domain) || aliasMatches(alias, "localhost") {
			return nil, fmt.Errorf("alias %q overlaps a reserved host or capability namespace", raw)
		}
		if seen[alias] {
			return nil, fmt.Errorf("duplicate alias %q", alias)
		}
		for host := range m.sshHosts {
			if httpCoversSSH(alias, host, domain) {
				return nil, fmt.Errorf("HTTP alias %q overlaps SSH hostname %q", alias, host)
			}
		}
		for _, share := range m.byID {
			if share == self {
				continue
			}
			// Keep aliases reserved until controller cleanup completes.
			for _, existing := range share.Aliases {
				if alias == existing {
					return nil, fmt.Errorf("alias %q is already registered", alias)
				}
			}
		}
		seen[alias] = true
		aliases = append(aliases, alias)
	}
	return aliases, nil
}

func httpCoversSSH(pattern, host, domain string) bool {
	// HTTP wildcards never route inside the gateway's own zone.
	return !strings.HasSuffix(host, "."+domain) && aliasMatches(pattern, host)
}

// ResolveHost uses Nginx precedence: exact, longest leading wildcard, then
// longest trailing wildcard. A disabled best match never falls back to a
// broader alias belonging to another share.
func (m *Manager) ResolveHost(host string) (*RuntimeShare, error) {
	if parsed, port, err := net.SplitHostPort(host); err == nil {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return nil, ErrNotFound
		}
		host = parsed
	}
	host = normalizeHost(host)
	if !validDNSName(host) {
		return nil, ErrNotFound
	}
	if token, err := tokens.FromHost(host, m.domain); err == nil {
		return m.Resolve(tokens.Sum(token))
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if name, reserved := m.sshHosts[host]; reserved {
		if s := m.byAlias[name]; s != nil && s.SSHHost == host {
			return m.resolveLocked(s)
		}
		return nil, ErrNotFound
	}
	// Never let broad trailing wildcards capture the admin host or any part
	// of the capability namespace, even when the capability is malformed.
	domain := normalizeHost(m.domain)
	if host == domain || strings.HasSuffix(host, "."+domain) {
		return nil, ErrNotFound
	}
	var best *RuntimeShare
	bestRank, bestLength := 0, 0
	for _, share := range m.byID {
		for _, alias := range share.Aliases {
			if !aliasMatches(alias, host) {
				continue
			}
			rank := 3
			if strings.HasPrefix(alias, "*.") {
				rank = 2
			} else if strings.HasSuffix(alias, ".*") {
				rank = 1
			}
			if rank > bestRank || (rank == bestRank && len(alias) > bestLength) {
				best, bestRank, bestLength = share, rank, len(alias)
			}
		}
	}
	if best == nil {
		return nil, ErrNotFound
	}
	return m.resolveLocked(best)
}
