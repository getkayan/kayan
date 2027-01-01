package session

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/getkayan/kayan/core/domain"
)

// Delegation describes an active grant at the token boundary. Its wire IDs
// are mapped by the application and impose no fields on stored identities.
// Increment Version whenever a relationship is revoked or replaced.
type Delegation struct {
	Subject, Actor, Tenant string
	Version                int
}

// DelegationStore loads the application-owned grant for an authenticated
// actor. Use factory for the destination and return an error for an absent,
// revoked or inactive relationship. Always scope the lookup to tenant.
type DelegationStore interface {
	FindDelegation(ctx context.Context, tenant, actor string, factory func() any) (any, error)
}

// DelegationSource adapts an application's grant model. Map must fail closed
// if the model cannot represent an active grant. Neither the actor nor the
// token holder chooses the subject.
type DelegationSource struct {
	Store   DelegationStore
	Factory func() any
	Map     func(any) (Delegation, error)
}

// DelegationToken is the authenticated envelope passed to the token strategy.
type DelegationToken struct {
	Delegation
	ID, Audience        string
	IssuedAt, ExpiresAt time.Time
}

// DelegationTokens binds both principals to one audience and lifetime.
// Verify must authenticate the entire envelope before returning it.
// Implementations and application callbacks must be safe for concurrent use.
type DelegationTokens interface {
	Issue(ctx context.Context, token DelegationToken) (string, error)
	Verify(ctx context.Context, raw string, now time.Time) (DelegationToken, error)
}

// DelegationEvent is a redacted observation of an exchange or validation.
// On denial the grant is empty so observers never trust unverified claims.
type DelegationEvent struct {
	Operation string
	Grant     Delegation
	Allowed   bool
}

// DelegationExchange mediates a standing grant after authentication. It
// never creates an ordinary session, refresh token or permission snapshot.
type DelegationExchange struct {
	audience string
	source   DelegationSource
	tokens   DelegationTokens
	clock    domain.Clock
	ttl      time.Duration
	generate domain.TokenGenerator
	policy   func(context.Context, Delegation) error
	observe  func(context.Context, DelegationEvent)
}

// ErrDelegationDenied covers missing, invalid, stale and disallowed grants.
var ErrDelegationDenied = errors.New("session: delegation denied")

type DelegationOption func(*DelegationExchange)

// WithDelegationTTL sets both the issuance lifetime and validation ceiling.
// Lowering it also rejects existing tokens issued with a longer lifetime.
func WithDelegationTTL(ttl time.Duration) DelegationOption {
	return func(x *DelegationExchange) { x.ttl = ttl }
}

// WithDelegationClock sets the time source for issuance and validation.
func WithDelegationClock(clock domain.Clock) DelegationOption {
	return func(x *DelegationExchange) { x.clock = clock }
}

// WithDelegationTokenGenerator supplies unique credential identifiers.
func WithDelegationTokenGenerator(g domain.TokenGenerator) DelegationOption {
	return func(x *DelegationExchange) { x.generate = g }
}

// WithDelegationPolicy allows an additional veto at issue and validation.
// Check both identities' permissions again for the requested operation.
func WithDelegationPolicy(f func(context.Context, Delegation) error) DelegationOption {
	return func(x *DelegationExchange) { x.policy = f }
}

// WithDelegationObserver reports outcomes without sharing raw credentials.
func WithDelegationObserver(f func(context.Context, DelegationEvent)) DelegationOption {
	return func(x *DelegationExchange) { x.observe = f }
}

// NewDelegationExchange builds an immutable exchange. The default lifetime
// is five minutes. A deployment must supply its own grant source and keys.
func NewDelegationExchange(audience string, source DelegationSource, tokens DelegationTokens, opts ...DelegationOption) (*DelegationExchange, error) {
	if strings.TrimSpace(audience) == "" || source.Store == nil || source.Factory == nil || source.Map == nil || tokens == nil {
		return nil, errors.New("session: delegation requires audience, store, factory, grant mapping and token strategy")
	}
	x := &DelegationExchange{audience: audience, source: source, tokens: tokens, ttl: 5 * time.Minute}
	for _, opt := range opts {
		if opt == nil {
			return nil, errors.New("session: nil delegation option")
		}
		opt(x)
	}
	if x.ttl < time.Second || x.ttl%time.Second != 0 {
		return nil, errors.New("session: delegation TTL must be a positive whole number of seconds")
	}
	x.clock = domain.ClockOrDefault(x.clock)
	x.generate = domain.TokenGeneratorOrDefault(x.generate)
	return x, nil
}

func (x *DelegationExchange) resolve(ctx context.Context, tenant, actor string) (Delegation, error) {
	if tenant == "" || actor == "" {
		return Delegation{}, ErrDelegationDenied
	}
	model, err := x.source.Store.FindDelegation(ctx, tenant, actor, x.source.Factory)
	if err != nil || model == nil {
		return Delegation{}, ErrDelegationDenied
	}
	d, err := x.source.Map(model)
	if err != nil || d.Subject == "" || d.Subject == actor || d.Actor != actor || d.Tenant != tenant || d.Version < 0 {
		return Delegation{}, ErrDelegationDenied
	}
	return d, nil
}

func (x *DelegationExchange) allowed(ctx context.Context, d Delegation) bool {
	return (x.policy == nil || x.policy(ctx, d) == nil) && ctx.Err() == nil
}

func (x *DelegationExchange) report(ctx context.Context, op string, d Delegation, err error) {
	if x.observe != nil {
		x.observe(ctx, DelegationEvent{Operation: op, Grant: d, Allowed: err == nil})
	}
}

// Exchange takes the tenant and actor from an already authenticated
// identity. Never pass identifiers supplied directly by a request.
func (x *DelegationExchange) Exchange(ctx context.Context, tenant, actor string) (raw string, grant Delegation, err error) {
	defer func() { x.report(ctx, "exchange", grant, err) }()
	if err := ctx.Err(); err != nil {
		return "", Delegation{}, err
	}
	d, err := x.resolve(ctx, tenant, actor)
	if err != nil || !x.allowed(ctx, d) {
		return "", Delegation{}, ErrDelegationDenied
	}
	id, err := x.generate()
	if err != nil {
		return "", Delegation{}, fmt.Errorf("session: generate delegation identifier: %w", err)
	}
	if id == "" {
		return "", Delegation{}, ErrDelegationDenied
	}
	now := x.clock.Now().UTC().Truncate(time.Second)
	raw, err = x.tokens.Issue(ctx, DelegationToken{Delegation: d, ID: id, Audience: x.audience, IssuedAt: now, ExpiresAt: now.Add(x.ttl)})
	if err != nil {
		return "", Delegation{}, fmt.Errorf("session: issue delegation: %w", err)
	}
	if raw == "" || ctx.Err() != nil {
		return "", Delegation{}, ErrDelegationDenied
	}
	return raw, d, nil
}

// Validate authenticates the token before any grant lookup, then checks
// the live binding and optional policy again, including on replay.
func (x *DelegationExchange) Validate(ctx context.Context, raw string) (grant Delegation, err error) {
	defer func() { x.report(ctx, "validate", grant, err) }()
	if err := ctx.Err(); err != nil {
		return Delegation{}, err
	}
	if raw == "" {
		return Delegation{}, ErrDelegationDenied
	}
	now := x.clock.Now().UTC()
	t, err := x.tokens.Verify(ctx, raw, now)
	if err != nil || t.ID == "" || t.Audience != x.audience || t.IssuedAt.IsZero() || t.IssuedAt.After(now) || !now.Before(t.ExpiresAt) || t.ExpiresAt.After(t.IssuedAt.Add(x.ttl)) {
		return Delegation{}, ErrDelegationDenied
	}
	d, err := x.resolve(ctx, t.Tenant, t.Actor)
	if err != nil || d != t.Delegation || !x.allowed(ctx, d) {
		return Delegation{}, ErrDelegationDenied
	}
	return d, nil
}
