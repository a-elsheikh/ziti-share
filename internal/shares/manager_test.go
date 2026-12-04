package shares

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/a-elsheikh/ziti-share/internal/tokens"
	"github.com/a-elsheikh/ziti-share/internal/ziti"
)

type fakeContext struct {
	mu     sync.Mutex
	closed bool
}

func (f *fakeContext) DialContext(context.Context, string, ziti.Destination) (net.Conn, error) {
	a, b := net.Pipe()
	go func() { _ = b.Close() }()
	return a, nil
}
func (f *fakeContext) Close() { f.mu.Lock(); f.closed = true; f.mu.Unlock() }

type fakeZiti struct {
	mu                             sync.Mutex
	policyErr                      error
	identityDeleted, policyDeleted bool
	identityArg, serviceArg        string
	ctx                            *fakeContext
}

func (f *fakeZiti) ControllerInfo(context.Context) (ziti.ControllerInfo, error) {
	return ziti.ControllerInfo{Version: "1.6.12"}, nil
}
func (f *fakeZiti) ListShareableServices(context.Context) ([]ziti.Service, error) {
	return []ziti.Service{{ID: "svc-1", Name: "app", UpstreamScheme: "http", UpstreamHost: "app.internal", UpstreamPort: 80, Destination: ziti.Destination{Protocol: "tcp", Address: "app.internal", Port: 80}}}, nil
}
func (f *fakeZiti) CreateShareIdentity(context.Context, string) (*ziti.ProvisionedIdentity, error) {
	return &ziti.ProvisionedIdentity{ID: "identity-1", JWT: "jwt"}, nil
}
func (f *fakeZiti) CreateDialPolicy(_ context.Context, _ string, identityID, serviceID string) (*ziti.ProvisionedPolicy, error) {
	f.identityArg, f.serviceArg = identityID, serviceID
	if f.policyErr != nil {
		return nil, f.policyErr
	}
	return &ziti.ProvisionedPolicy{ID: "policy-1"}, nil
}
func (f *fakeZiti) EnrollIdentity(context.Context, *ziti.ProvisionedIdentity) (ziti.Context, error) {
	f.ctx = &fakeContext{}
	return f.ctx, nil
}
func (f *fakeZiti) DeleteDialPolicy(context.Context, string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.policyDeleted = true
	return nil
}
func (f *fakeZiti) DeleteIdentity(context.Context, string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.identityDeleted = true
	return nil
}
func (f *fakeZiti) CleanupMarkedResources(context.Context) error { return nil }

func TestCreateUsesExactEntitiesAndRevoke(t *testing.T) {
	f := &fakeZiti{}
	m := New(f, "share.example.com", 2, 2, time.Hour, time.Hour)
	created, err := m.Create(context.Background(), CreateRequest{ServiceID: "svc-1", TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if f.identityArg != "identity-1" || f.serviceArg != "svc-1" {
		t.Fatalf("policy args = %q, %q", f.identityArg, f.serviceArg)
	}
	token := strings.TrimSuffix(strings.TrimPrefix(created.URL, "https://"), ".share.example.com")
	if _, err := m.Resolve(tokens.Sum(token)); err != nil {
		t.Fatal(err)
	}
	views := m.List()
	if len(views) != 1 || views[0].URL != created.URL {
		t.Fatalf("active share URL = %#v", views)
	}
	if err := m.Revoke(context.Background(), created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Resolve(tokens.Sum(token)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("resolve after revoke = %v", err)
	}
	if !f.policyDeleted || !f.identityDeleted || !f.ctx.closed {
		t.Fatal("revocation did not clean all resources")
	}
	_ = m.Shutdown(context.Background())
}

func TestCreationRollbackDeletesIdentity(t *testing.T) {
	f := &fakeZiti{policyErr: errors.New("no policy")}
	m := New(f, "share.example.com", 2, 2, time.Hour, time.Hour)
	_, err := m.Create(context.Background(), CreateRequest{ServiceID: "svc-1", TTL: time.Minute})
	if err == nil || !f.identityDeleted {
		t.Fatalf("err=%v identityDeleted=%v", err, f.identityDeleted)
	}
	_ = m.Shutdown(context.Background())
}

func TestShareCapacityFailsFast(t *testing.T) {
	share := &RuntimeShare{Connections: make(chan struct{}, 1)}
	if err := share.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := share.Acquire(context.Background()); !errors.Is(err, ErrCapacity) {
		t.Fatalf("second acquire error = %v", err)
	}
	share.Release()
}

func TestRequestTimeExpiration(t *testing.T) {
	f := &fakeZiti{}
	m := New(f, "share.example.com", 2, 2, time.Hour, time.Hour)
	created, err := m.Create(context.Background(), CreateRequest{ServiceID: "svc-1", TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSuffix(strings.TrimPrefix(created.URL, "https://"), ".share.example.com")
	m.now = func() time.Time { return *created.ExpiresAt }
	if _, err := m.Resolve(tokens.Sum(token)); !errors.Is(err, ErrExpired) {
		t.Fatalf("resolve = %v", err)
	}
	_ = m.Shutdown(context.Background())
}

func TestExclusiveShareHasOneAtomicClaim(t *testing.T) {
	f := &fakeZiti{}
	m := New(f, "share.example.com", 2, 2, time.Hour, time.Hour)
	created, err := m.Create(context.Background(), CreateRequest{ServiceID: "svc-1", TTL: time.Minute, Exclusive: true})
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSuffix(strings.TrimPrefix(created.URL, "https://"), ".share.example.com")
	share, err := m.Resolve(tokens.Sum(token))
	if err != nil {
		t.Fatal(err)
	}
	if access := m.ClientAccess(share, ""); access != ClientUnclaimed {
		t.Fatalf("access = %v", access)
	}
	nonce := m.ClaimNonce(share)
	const attempts = 20
	results := make(chan string, attempts)
	var wg sync.WaitGroup
	for range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			client, err := m.Claim(share, nonce)
			if err == nil {
				results <- client
			}
		}()
	}
	wg.Wait()
	close(results)
	winners := make([]string, 0)
	for client := range results {
		winners = append(winners, client)
	}
	if len(winners) != 1 {
		t.Fatalf("claim winners = %d", len(winners))
	}
	if m.ClientAccess(share, winners[0]) != ClientAllowed || m.ClientAccess(share, "wrong") != ClientDenied {
		t.Fatal("client binding was not enforced")
	}
	views := m.List()
	if len(views) != 1 || !views[0].Exclusive || !views[0].Claimed || views[0].ClaimedAt == nil {
		t.Fatalf("view = %#v", views)
	}
	_ = m.Shutdown(context.Background())
}
