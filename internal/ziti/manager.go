package ziti

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
)

type ControllerInfo struct {
	Version string
	OIDC    bool // Signed in with OIDC rather than an API session.
	major   int
}

type Service struct {
	ID             string      `json:"id"`
	Name           string      `json:"name"`
	RoleAttributes []string    `json:"-"`
	UpstreamScheme string      `json:"upstreamScheme"`
	UpstreamHost   string      `json:"upstreamHost"`
	UpstreamPort   int         `json:"upstreamPort"`
	CAFile         string      `json:"-"`
	Destination    Destination `json:"-"`
}

type PortRange struct{ Low, High int }

type Destination struct {
	Protocol                                     string
	Address                                      string
	Port                                         int
	ForwardProtocol, ForwardAddress, ForwardPort bool
	AllowedProtocols, AllowedAddresses           []string
	AllowedPortRanges                            []PortRange
}

func ValidateDestination(d Destination) error {
	if d.Protocol != "tcp" {
		return errors.New("HTTP shares require a TCP destination")
	}
	if d.Address == "" {
		return errors.New("destination address is required")
	}
	if d.Port < 1 || d.Port > 65535 {
		return errors.New("destination port must be between 1 and 65535")
	}
	if d.ForwardProtocol && !slices.Contains(d.AllowedProtocols, d.Protocol) {
		return errors.New("destination protocol is not allowed by host.v1")
	}
	if d.ForwardAddress && !addressAllowed(d.Address, d.AllowedAddresses) {
		return errors.New("destination address is not allowed by host.v1")
	}
	if d.ForwardPort && !portAllowed(d.Port, d.AllowedPortRanges) {
		return errors.New("destination port is not allowed by host.v1")
	}
	return nil
}

func addressAllowed(address string, allowed []string) bool {
	for _, constraint := range allowed {
		if strings.EqualFold(address, constraint) {
			return true
		}
		if strings.HasPrefix(constraint, "*.") && len(address) > len(constraint)-1 && strings.HasSuffix(strings.ToLower(address), strings.ToLower(constraint[1:])) {
			return true
		}
		if _, network, err := net.ParseCIDR(constraint); err == nil {
			if ip := net.ParseIP(address); ip != nil && network.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func portAllowed(port int, allowed []PortRange) bool {
	for _, r := range allowed {
		if port >= r.Low && port <= r.High {
			return true
		}
	}
	return false
}

type ProvisionedIdentity struct {
	ID   string
	Name string
	JWT  string
}

type ProvisionedPolicy struct{ ID, Name string }

type Context interface {
	DialContext(context.Context, string, Destination) (net.Conn, error)
	Close()
}

type Manager interface {
	ControllerInfo(context.Context) (ControllerInfo, error)
	ListShareableServices(context.Context) ([]Service, error)
	CreateShareIdentity(context.Context, string) (*ProvisionedIdentity, error)
	CreateDialPolicy(context.Context, string, string, string) (*ProvisionedPolicy, error)
	EnrollIdentity(context.Context, *ProvisionedIdentity) (Context, error)
	DeleteDialPolicy(context.Context, string) error
	DeleteIdentity(context.Context, string) error
	CleanupMarkedResources(context.Context) error
}
