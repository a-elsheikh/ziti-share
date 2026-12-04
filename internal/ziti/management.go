package ziti

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/a-elsheikh/ziti-share/internal/config"
	"github.com/a-elsheikh/ziti-share/internal/settings"
	zitisdk "github.com/openziti/sdk-golang/ziti"
	"github.com/openziti/sdk-golang/ziti/enroll"
)

type RESTManager struct {
	baseURL, authMode, prefix, managedBy, upstreamCAFile string
	client                                               *http.Client
	mu                                                   sync.RWMutex
	username, password                                   string
	session                                              session
	roles                                                []string
}

type envelope[T any] struct {
	Data T `json:"data"`
}
type listEnvelope struct {
	Data []entity `json:"data"`
	Meta struct {
		Pagination struct {
			TotalCount int `json:"totalCount"`
		} `json:"pagination"`
	} `json:"meta"`
}
type entity struct {
	ID             string                     `json:"id"`
	Name           string                     `json:"name"`
	Tags           map[string]any             `json:"tags"`
	RoleAttributes []string                   `json:"roleAttributes"`
	Config         map[string]json.RawMessage `json:"config"`
}

func NewRESTManager(c config.Config) (*RESTManager, error) {
	u, err := url.Parse(c.ControllerURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("ZITI_CONTROLLER_URL must be an https URL")
	}
	if !strings.HasSuffix(u.Path, "/edge/management/v1") {
		u.Path = strings.TrimSuffix(u.Path, "/") + "/edge/management/v1"
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: c.ZitiCAPool, MinVersion: tls.VersionTLS12}}
	return &RESTManager{baseURL: strings.TrimSuffix(u.String(), "/"), authMode: c.AuthMode, prefix: c.ResourcePrefix, managedBy: c.ManagedBy, upstreamCAFile: c.UpstreamCAFile, client: &http.Client{Transport: transport, Timeout: 30 * time.Second}}, nil
}

func (m *RESTManager) reauthenticate(ctx context.Context) error {
	m.mu.RLock()
	username, password := m.username, m.password
	m.mu.RUnlock()
	if username == "" || password == "" {
		return errors.New("management login required")
	}
	return m.AuthenticateCredentials(ctx, username, password)
}

func (m *RESTManager) ClearCredentials() {
	m.mu.Lock()
	m.username, m.password, m.session = "", "", session{}
	m.mu.Unlock()
}

// SetServiceRoles selects which services can be shared.
func (m *RESTManager) SetServiceRoles(roles []string) {
	m.mu.Lock()
	m.roles = roles
	m.mu.Unlock()
}

func (m *RESTManager) shareable(service entity) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.ContainsFunc(m.roles, func(role string) bool {
		return role == settings.AllServices || slices.Contains(service.RoleAttributes, role)
	})
}

func (m *RESTManager) ListShareableServices(ctx context.Context) ([]Service, error) {
	items, err := m.listEntities(ctx, "/services?configTypes=host.v1,intercept.v1")
	if err != nil {
		return nil, err
	}
	result := make([]Service, 0)
	for _, item := range items {
		if m.shareable(item) {
			service, ok := serviceDefaults(item)
			if !ok {
				continue
			}
			service.CAFile = m.upstreamCAFile
			result = append(result, service)
		}
	}
	slices.SortFunc(result, func(a, b Service) int { return strings.Compare(a.Name, b.Name) })
	return result, nil
}

type portRangeJSON struct {
	Low  int `json:"low"`
	High int `json:"high"`
}
type hostConfig struct {
	Protocol          string          `json:"protocol"`
	Address           string          `json:"address"`
	Port              int             `json:"port"`
	ForwardProtocol   bool            `json:"forwardProtocol"`
	ForwardAddress    bool            `json:"forwardAddress"`
	ForwardPort       bool            `json:"forwardPort"`
	AllowedProtocols  []string        `json:"allowedProtocols"`
	AllowedAddresses  []string        `json:"allowedAddresses"`
	AllowedPortRanges []portRangeJSON `json:"allowedPortRanges"`
}
type interceptConfig struct {
	Protocols  []string        `json:"protocols"`
	Addresses  []string        `json:"addresses"`
	PortRanges []portRangeJSON `json:"portRanges"`
}

func serviceDefaults(item entity) (Service, bool) {
	var intercept interceptConfig
	if raw := item.Config["intercept.v1"]; len(raw) != 0 {
		_ = json.Unmarshal(raw, &intercept)
	}
	var host hostConfig
	if raw := item.Config["host.v1"]; len(raw) == 0 {
		address := firstConcreteValue(intercept.Addresses)
		if address == "" {
			address = item.Name
		}
		port := firstRangePort(intercept.PortRanges)
		if port == 0 {
			port = 443
		}
		destination := Destination{Protocol: "tcp", Address: address, Port: port}
		return Service{ID: item.ID, Name: item.Name, RoleAttributes: item.RoleAttributes, UpstreamScheme: defaultScheme(port), UpstreamHost: address, UpstreamPort: port, Destination: destination}, true
	} else if json.Unmarshal(raw, &host) != nil {
		return Service{}, false
	}
	destination := Destination{Protocol: host.Protocol, Address: host.Address, Port: host.Port, ForwardProtocol: host.ForwardProtocol, ForwardAddress: host.ForwardAddress, ForwardPort: host.ForwardPort, AllowedProtocols: host.AllowedProtocols, AllowedAddresses: host.AllowedAddresses}
	for _, r := range host.AllowedPortRanges {
		destination.AllowedPortRanges = append(destination.AllowedPortRanges, PortRange{Low: r.Low, High: r.High})
	}
	if destination.ForwardProtocol {
		destination.Protocol = firstMatching("tcp", intercept.Protocols, host.AllowedProtocols)
	}
	if destination.Protocol != "tcp" {
		return Service{}, false
	}
	if destination.ForwardAddress {
		destination.Address = firstAllowedAddress(intercept.Addresses, host.AllowedAddresses)
	}
	if destination.ForwardPort {
		destination.Port = firstAllowedPort(intercept.PortRanges, destination.AllowedPortRanges)
	}
	if ValidateDestination(destination) != nil {
		return Service{}, false
	}
	return Service{ID: item.ID, Name: item.Name, RoleAttributes: item.RoleAttributes, UpstreamScheme: defaultScheme(destination.Port), UpstreamHost: destination.Address, UpstreamPort: destination.Port, Destination: destination}, true
}

func defaultScheme(port int) string {
	if port == 80 {
		return "http"
	}
	return "https"
}

func firstMatching(want string, sets ...[]string) string {
	for _, set := range sets {
		if slices.Contains(set, want) {
			return want
		}
	}
	return ""
}
func firstAllowedAddress(preferred, allowed []string) string {
	for _, address := range preferred {
		if concreteAddress(address) && addressAllowed(address, allowed) {
			return address
		}
	}
	for _, address := range allowed {
		if concreteAddress(address) {
			return address
		}
	}
	return ""
}
func concreteAddress(address string) bool {
	return address != "" && !strings.Contains(address, "*") && !strings.Contains(address, "/")
}
func firstConcreteValue(addresses []string) string {
	for _, address := range addresses {
		if concreteAddress(address) {
			return address
		}
	}
	return ""
}
func firstRangePort(ranges []portRangeJSON) int {
	for _, r := range ranges {
		if r.Low > 0 && r.Low <= r.High {
			return r.Low
		}
	}
	return 0
}

func firstAllowedPort(preferred []portRangeJSON, allowed []PortRange) int {
	for _, candidate := range preferred {
		for port := candidate.Low; port <= candidate.High && port <= 65535; port++ {
			if portAllowed(port, allowed) {
				return port
			}
		}
	}
	for _, r := range allowed {
		if r.Low > 0 && r.Low <= r.High {
			return r.Low
		}
	}
	return 0
}

func (m *RESTManager) CreateShareIdentity(ctx context.Context, shareID string) (*ProvisionedIdentity, error) {
	name := m.prefix + shareID
	body := map[string]any{"name": name, "type": "Default", "isAdmin": false, "roleAttributes": []string{}, "enrollment": map[string]bool{"ott": true}, "tags": m.tags(shareID)}
	var out envelope[entity]
	if err := m.request(ctx, http.MethodPost, "/identities", body, &out, true); err != nil {
		return nil, err
	}
	if out.Data.ID == "" {
		return nil, errors.New("identity creation returned no ID")
	}
	var enrollments envelope[[]struct {
		JWT    string `json:"jwt"`
		Method string `json:"method"`
	}]
	if err := m.request(ctx, http.MethodGet, "/identities/"+url.PathEscape(out.Data.ID)+"/enrollments", nil, &enrollments, true); err != nil {
		return nil, err
	}
	for _, e := range enrollments.Data {
		if e.JWT != "" {
			return &ProvisionedIdentity{ID: out.Data.ID, Name: name, JWT: e.JWT}, nil
		}
	}
	return nil, errors.New("identity creation returned no OTT enrollment JWT")
}

func (m *RESTManager) CreateDialPolicy(ctx context.Context, shareID, identityID, serviceID string) (*ProvisionedPolicy, error) {
	name := m.prefix + "policy-" + shareID
	body := map[string]any{"name": name, "type": "Dial", "semantic": "AnyOf", "identityRoles": []string{"@" + identityID}, "serviceRoles": []string{"@" + serviceID}, "postureCheckRoles": []string{}, "tags": m.tags(shareID)}
	var out envelope[entity]
	if err := m.request(ctx, http.MethodPost, "/service-policies", body, &out, true); err != nil {
		return nil, err
	}
	if out.Data.ID == "" {
		return nil, errors.New("policy creation returned no ID")
	}
	return &ProvisionedPolicy{ID: out.Data.ID, Name: name}, nil
}

type sdkContext struct{ zitisdk.Context }

func (c sdkContext) DialContext(ctx context.Context, service string, destination Destination) (net.Conn, error) {
	if !destination.ForwardProtocol && !destination.ForwardAddress && !destination.ForwardPort {
		return c.Context.DialContext(ctx, service)
	}
	encoded, err := destinationAppData(destination)
	if err != nil {
		return nil, err
	}
	return c.Context.DialContextWithOptions(ctx, service, &zitisdk.DialOptions{AppData: encoded})
}

func destinationAppData(destination Destination) ([]byte, error) {
	appData := map[string]string{}
	if destination.ForwardProtocol {
		appData["dst_protocol"] = destination.Protocol
	}
	if destination.ForwardAddress {
		if net.ParseIP(destination.Address) != nil {
			appData["dst_ip"] = destination.Address
		} else {
			appData["dst_hostname"] = destination.Address
		}
	}
	if destination.ForwardPort {
		appData["dst_port"] = strconv.Itoa(destination.Port)
	}
	return json.Marshal(appData)
}

func (m *RESTManager) EnrollIdentity(ctx context.Context, identity *ProvisionedIdentity) (Context, error) {
	claims, _, err := enroll.ParseToken(identity.JWT)
	if err != nil {
		return nil, fmt.Errorf("parse enrollment token: %w", err)
	}
	type result struct {
		cfg *zitisdk.Config
		err error
	}
	ch := make(chan result, 1)
	go func() {
		cfg, err := enroll.Enroll(enroll.EnrollmentFlags{Token: claims, KeyAlg: zitisdk.KeyAlgVar("EC")})
		ch <- result{cfg, err}
	}()
	var cfg *zitisdk.Config
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		cfg = r.cfg
	}
	ztx, err := zitisdk.NewContext(cfg)
	if err != nil {
		return nil, err
	}
	chErr := make(chan error, 1)
	go func() { chErr <- ztx.Authenticate() }()
	select {
	case <-ctx.Done():
		ztx.Close()
		return nil, ctx.Err()
	case err = <-chErr:
	}
	if err != nil {
		ztx.Close()
		return nil, err
	}
	return sdkContext{ztx}, nil
}

func (m *RESTManager) DeleteDialPolicy(ctx context.Context, id string) error {
	return m.delete(ctx, "/service-policies/"+url.PathEscape(id))
}
func (m *RESTManager) DeleteIdentity(ctx context.Context, id string) error {
	return m.delete(ctx, "/identities/"+url.PathEscape(id))
}
func (m *RESTManager) delete(ctx context.Context, path string) error {
	return m.request(ctx, http.MethodDelete, path, nil, nil, true)
}

func (m *RESTManager) CleanupMarkedResources(ctx context.Context) error {
	policies, err := m.owned(ctx, "/service-policies")
	if err != nil {
		return err
	}
	for _, p := range policies {
		if err := m.DeleteDialPolicy(ctx, p.ID); err != nil {
			return fmt.Errorf("delete stale policy %s: %w", p.ID, err)
		}
	}
	if remaining, err := m.owned(ctx, "/service-policies"); err != nil || len(remaining) != 0 {
		return fmt.Errorf("verify stale policy cleanup: remaining=%d err=%v", len(remaining), err)
	}
	identities, err := m.owned(ctx, "/identities")
	if err != nil {
		return err
	}
	for _, i := range identities {
		if err := m.DeleteIdentity(ctx, i.ID); err != nil {
			return fmt.Errorf("delete stale identity %s: %w", i.ID, err)
		}
	}
	if remaining, err := m.owned(ctx, "/identities"); err != nil || len(remaining) != 0 {
		return fmt.Errorf("verify stale identity cleanup: remaining=%d err=%v", len(remaining), err)
	}
	return nil
}

func (m *RESTManager) owned(ctx context.Context, path string) ([]entity, error) {
	items, err := m.listEntities(ctx, path)
	if err != nil {
		return nil, err
	}
	owned := make([]entity, 0)
	for _, e := range items {
		if strings.HasPrefix(e.Name, m.prefix) && fmt.Sprint(e.Tags["managedBy"]) == m.managedBy {
			owned = append(owned, e)
		}
	}
	return owned, nil
}

func (m *RESTManager) listEntities(ctx context.Context, path string) ([]entity, error) {
	const limit = 100
	result := make([]entity, 0)
	for offset := 0; ; offset += limit {
		var page listEnvelope
		separator := "?"
		if strings.Contains(path, "?") {
			separator = "&"
		}
		requestPath := fmt.Sprintf("%s%slimit=%d&offset=%d", path, separator, limit, offset)
		if err := m.request(ctx, http.MethodGet, requestPath, nil, &page, true); err != nil {
			return nil, err
		}
		result = append(result, page.Data...)
		if len(page.Data) < limit || (page.Meta.Pagination.TotalCount > 0 && len(result) >= page.Meta.Pagination.TotalCount) {
			return result, nil
		}
	}
}

func (m *RESTManager) tags(shareID string) map[string]string {
	return map[string]string{"managedBy": m.managedBy, "resourceVersion": "1", "shareId": shareID}
}

func (m *RESTManager) request(ctx context.Context, method, path string, body, out any, auth bool) error {
	var payload []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = b
	}
	for attempt := 0; attempt < 2; attempt++ {
		var reader io.Reader
		if payload != nil {
			reader = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, m.baseURL+path, reader)
		if err != nil {
			return err
		}
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if auth {
			m.mu.RLock()
			session := m.session
			m.mu.RUnlock()
			if session.header != "" {
				req.Header.Set(session.header, session.value)
			}
		}
		resp, err := m.client.Do(req)
		if err != nil {
			return err
		}
		if auth && resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			resp.Body.Close()
			if err := m.reauthenticate(ctx); err != nil {
				return err
			}
			continue
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound && method == http.MethodDelete {
			return nil
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			return fmt.Errorf("management API %s %s: %s", method, path, resp.Status)
		}
		if out == nil || resp.StatusCode == http.StatusNoContent {
			return nil
		}
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return fmt.Errorf("decode management response: %w", err)
		}
		return nil
	}
	return errors.New("management authentication retry exhausted")
}
