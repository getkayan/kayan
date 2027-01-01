package session

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getkayan/kayan/core/domain"
	"github.com/getkayan/kayan/core/keys"
	"github.com/golang-jwt/jwt/v5"
)

// This is the application's model. Its field names and ID types are its own.
type assignment struct {
	Principal, Worker int
	Org               string
	Generation        int
}

type assignmentStore struct {
	row assignment
	err error
}

func (s *assignmentStore) FindDelegation(_ context.Context, _, _ string, factory func() any) (any, error) {
	if s.err != nil {
		return nil, s.err
	}
	a := factory().(*assignment)
	*a = s.row
	return a, nil
}

func (s *assignmentStore) source() DelegationSource {
	return DelegationSource{
		Store: s, Factory: func() any { return new(assignment) },
		Map: func(v any) (Delegation, error) {
			a, ok := v.(*assignment)
			if !ok || a == nil || a.Principal == 0 {
				return Delegation{}, errors.New("missing assignment")
			}
			return Delegation{Subject: fmt.Sprint(a.Principal), Actor: fmt.Sprint(a.Worker), Tenant: a.Org, Version: a.Generation}, nil
		},
	}
}

func testDelegationKeys(t *testing.T) *keys.StaticProvider {
	t.Helper()
	p, err := keys.NewDerivedHS256Provider([]byte(strings.Repeat("x", 32)), "delegated")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func testExchange(t *testing.T, store *assignmentStore, p keys.Provider, opts ...DelegationOption) *DelegationExchange {
	t.Helper()
	tokens, err := NewJWTDelegationTokens(keys.NewJWTSigner(p), keys.Verifier(p))
	if err != nil {
		t.Fatal(err)
	}
	x, err := NewDelegationExchange("tools", store.source(), tokens, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func TestDelegationLiveGrant(t *testing.T) {
	ctx := t.Context()
	initial := assignment{42, 7, "one", 4}
	store := &assignmentStore{row: initial}
	x := testExchange(t, store, testDelegationKeys(t))
	raw, d, err := x.Exchange(ctx, "one", "7")
	if err != nil || d != (Delegation{Subject: "42", Actor: "7", Tenant: "one", Version: 4}) {
		t.Fatal(d, err)
	}
	if got, err := x.Validate(ctx, raw); err != nil || got != d {
		t.Fatal(got, err)
	}
	for _, tc := range []struct {
		name   string
		change func(*assignmentStore)
	}{
		{"inactive", func(g *assignmentStore) { g.err = errors.New("inactive") }},
		{"tenant", func(g *assignmentStore) { g.row.Org = "two" }},
		{"actor", func(g *assignmentStore) { g.row.Worker++ }},
		{"subject", func(g *assignmentStore) { g.row.Principal++ }},
		{"self", func(g *assignmentStore) { g.row.Principal = g.row.Worker }},
		{"generation", func(g *assignmentStore) { g.row.Generation++ }},
		{"unmapped", func(g *assignmentStore) { g.row.Principal = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			*store = assignmentStore{row: initial}
			tc.change(store)
			if got, err := x.Validate(ctx, raw); !errors.Is(err, ErrDelegationDenied) || got != (Delegation{}) {
				t.Fatal(got, err)
			}
		})
	}
	*store = assignmentStore{row: initial}
	if _, _, err := x.Exchange(ctx, "two", "7"); !errors.Is(err, ErrDelegationDenied) {
		t.Fatal("issued across tenants", err)
	}
}

func TestDelegationClockPolicyAndEvents(t *testing.T) {
	ctx := t.Context()
	store := &assignmentStore{row: assignment{42, 7, "one", 4}}
	now := time.Unix(1700000000, 0)
	permitted := true
	var events []DelegationEvent
	x := testExchange(t, store, testDelegationKeys(t),
		WithDelegationClock(domain.ClockFunc(func() time.Time { return now })),
		WithDelegationTTL(20*time.Second),
		WithDelegationTokenGenerator(func() (string, error) { return "test-jti", nil }),
		WithDelegationPolicy(func(_ context.Context, d Delegation) error {
			if !permitted || d.Subject != "42" {
				return errors.New("denied")
			}
			return nil
		}),
		WithDelegationObserver(func(_ context.Context, e DelegationEvent) { events = append(events, e) }))
	raw, d, err := x.Exchange(ctx, "one", "7")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := x.tokens.Verify(ctx, raw, now)
	if err != nil || tok.ID != "test-jti" || tok.ExpiresAt.Sub(tok.IssuedAt) != 20*time.Second {
		t.Fatal(tok, err)
	}
	now = now.Add(19 * time.Second)
	if got, err := x.Validate(ctx, raw); err != nil || got != d {
		t.Fatal(got, err)
	}
	permitted = false
	if _, err := x.Validate(ctx, raw); !errors.Is(err, ErrDelegationDenied) {
		t.Fatal(err)
	}
	if _, _, err := x.Exchange(ctx, "one", "7"); !errors.Is(err, ErrDelegationDenied) {
		t.Fatal(err)
	}
	permitted = true
	now = now.Add(time.Second)
	if _, err := x.Validate(ctx, raw); !errors.Is(err, ErrDelegationDenied) {
		t.Fatal("accepted expired token", err)
	}
	want := []DelegationEvent{{"exchange", d, true}, {"validate", d, true}, {"validate", Delegation{}, false}, {"exchange", Delegation{}, false}, {"validate", Delegation{}, false}}
	if len(want) != len(events) {
		t.Fatal(events)
	}
	for i, e := range events {
		if e != want[i] {
			t.Fatal(i, e)
		}
	}
}

func TestDelegationKeyRotation(t *testing.T) {
	ctx := t.Context()
	store := &assignmentStore{row: assignment{42, 7, "one", 4}}
	p := testDelegationKeys(t)
	x := testExchange(t, store, p)
	first, _, err := x.Exchange(ctx, "one", "7")
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	next := &keys.Key{KID: "next", Method: jwt.SigningMethodEdDSA, Private: priv, Public: pub}
	if err := p.Rotate(next); err != nil {
		t.Fatal(err)
	}
	second, _, err := x.Exchange(ctx, "one", "7")
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{first, second} {
		if _, err := x.Validate(ctx, raw); err != nil {
			t.Fatal(err)
		}
	}
	onlyNew := testExchange(t, store, keys.NewStaticProvider(next))
	if _, err := onlyNew.Validate(ctx, first); !errors.Is(err, ErrDelegationDenied) {
		t.Fatal("retired key accepted")
	}
	if _, err := onlyNew.Validate(ctx, second); err != nil {
		t.Fatal(err)
	}
}

type unexpectedLookup struct{ t *testing.T }

func (s unexpectedLookup) FindDelegation(context.Context, string, string, func() any) (any, error) {
	s.t.Fatal("invalid token reached the grant store")
	return nil, nil
}

func TestDelegationInvalidEnvelope(t *testing.T) {
	ctx := t.Context()
	store := &assignmentStore{row: assignment{42, 7, "one", 4}}
	p := testDelegationKeys(t)
	x := testExchange(t, store, p)
	raw, _, err := x.Exchange(ctx, "one", "7")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.Validate(ctx, raw); err != nil {
		t.Fatal(err)
	}
	src := store.source()
	src.Store = unexpectedLookup{t}
	reject, err := NewDelegationExchange("tools", src, x.tokens)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", raw + "bad", "malformed"} {
		if _, err := reject.Validate(ctx, bad); !errors.Is(err, ErrDelegationDenied) {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name   string
		change func(*delegatedClaims, map[string]any)
	}{
		{"type", func(_ *delegatedClaims, h map[string]any) { h["typ"] = "JWT" }},
		{"audience", func(c *delegatedClaims, _ map[string]any) { c.Audience[0] = "other" }},
		{"extra audience", func(c *delegatedClaims, _ map[string]any) { c.Audience = append(c.Audience, "extra") }},
		{"long lifetime", func(c *delegatedClaims, _ map[string]any) {
			c.ExpiresAt = jwt.NewNumericDate(c.IssuedAt.Add(301 * time.Second))
		}},
		{"missing issued", func(c *delegatedClaims, _ map[string]any) { c.IssuedAt = nil }},
		{"missing expiry", func(c *delegatedClaims, _ map[string]any) { c.ExpiresAt = nil }},
		{"missing version", func(c *delegatedClaims, _ map[string]any) { c.Version = nil }},
		{"missing actor", func(c *delegatedClaims, _ map[string]any) { c.Actor.Subject = "" }},
		{"missing id", func(c *delegatedClaims, _ map[string]any) { c.ID = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c delegatedClaims
			if _, err := jwt.ParseWithClaims(raw, &c, keys.Keyfunc(ctx, p)); err != nil {
				t.Fatal(err)
			}
			header := map[string]any{"typ": delegationType}
			tc.change(&c, header)
			signed, err := keys.NewJWTSigner(p).Sign(ctx, c, header)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := reject.Validate(ctx, signed); !errors.Is(err, ErrDelegationDenied) {
				t.Fatal(err)
			}
		})
	}
}

func TestDelegationConfiguration(t *testing.T) {
	store := &assignmentStore{row: assignment{42, 7, "one", 4}}
	p := testDelegationKeys(t)
	tokens, err := NewJWTDelegationTokens(keys.NewJWTSigner(p), keys.Verifier(p))
	if err != nil {
		t.Fatal(err)
	}
	for _, ttl := range []time.Duration{0, -time.Second, time.Millisecond} {
		if _, err := NewDelegationExchange("tools", store.source(), tokens, WithDelegationTTL(ttl)); err == nil {
			t.Fatal("invalid lifetime", ttl)
		}
	}
	if _, err := NewDelegationExchange("tools", DelegationSource{}, tokens); err == nil {
		t.Fatal("missing grant source")
	}
	if _, err := NewJWTDelegationTokens(keys.NewJWTSigner(p), nil); err == nil {
		t.Fatal("missing verifier")
	}
	failure := errors.New("generator unavailable")
	x := testExchange(t, store, p, WithDelegationTokenGenerator(func() (string, error) { return "", failure }))
	if raw, _, err := x.Exchange(t.Context(), "one", "7"); raw != "" || !errors.Is(err, failure) {
		t.Fatal("generator failure", err)
	}
}

func TestDelegationConcurrent(t *testing.T) {
	store := &assignmentStore{row: assignment{42, 7, "one", 4}}
	x := testExchange(t, store, testDelegationKeys(t))
	ctx := t.Context()
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			raw, want, err := x.Exchange(ctx, "one", "7")
			if err != nil {
				t.Error(err)
				return
			}
			if got, err := x.Validate(ctx, raw); err != nil || got != want {
				t.Error(got, err)
			}
		})
	}
	wg.Wait()
}

// The exchange owns authorization and lifetime checks even when the
// application supplies an opaque credential strategy instead of JWTs.
type opaqueCredentials struct {
	sync.Map
}

func (o *opaqueCredentials) Issue(_ context.Context, t DelegationToken) (string, error) {
	o.Store(t.ID, t)
	return t.ID, nil
}

func (o *opaqueCredentials) Verify(_ context.Context, raw string, _ time.Time) (DelegationToken, error) {
	v, ok := o.Load(raw)
	if !ok {
		return DelegationToken{}, ErrDelegationDenied
	}
	return v.(DelegationToken), nil
}

func TestDelegationOpaqueCredentials(t *testing.T) {
	store := &assignmentStore{row: assignment{42, 7, "one", 4}}
	tokens := new(opaqueCredentials)
	now := time.Unix(1700000000, 0)
	clock := WithDelegationClock(domain.ClockFunc(func() time.Time { return now }))
	x, err := NewDelegationExchange("reports", store.source(), tokens, clock)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	raw, want, err := x.Exchange(ctx, "one", "7")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := x.Validate(ctx, raw); err != nil || got != want {
		t.Fatal(got, err)
	}
	other, err := NewDelegationExchange("billing", store.source(), tokens, clock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Validate(ctx, raw); !errors.Is(err, ErrDelegationDenied) {
		t.Fatal("audience", err)
	}
	now = now.Add(5 * time.Minute)
	if _, err := x.Validate(ctx, raw); !errors.Is(err, ErrDelegationDenied) {
		t.Fatal("lifetime", err)
	}
}
