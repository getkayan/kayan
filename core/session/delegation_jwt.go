package session

import (
	"context"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// DelegationSigner is satisfied by keys.Signer, including remote signers.
type DelegationSigner interface {
	Sign(context.Context, jwt.Claims, map[string]any) (string, error)
}

// JWTDelegationTokens authenticates the signed envelope. The exchange
// enforces the lifetime, audience, active grant and application policy.
type JWTDelegationTokens struct {
	signer  DelegationSigner
	keyfunc func(context.Context) jwt.Keyfunc
}

var _ DelegationTokens = (*JWTDelegationTokens)(nil)

// NewJWTDelegationTokens accepts a signer and a context-aware verification
// key lookup. Use keys.Verifier with a dedicated provider. Custom lookups
// must enforce the configured algorithm for each key ID.
func NewJWTDelegationTokens(signer DelegationSigner, keyfunc func(context.Context) jwt.Keyfunc) (*JWTDelegationTokens, error) {
	if signer == nil || keyfunc == nil {
		return nil, errors.New("session: delegation requires a signer and verification key lookup")
	}
	return &JWTDelegationTokens{signer: signer, keyfunc: keyfunc}, nil
}

const delegationType = "kayan-delegation+jwt"

type actorClaim struct {
	Subject string `json:"sub"`
}
type delegatedClaims struct {
	jwt.RegisteredClaims
	Actor   actorClaim `json:"act"`
	Tenant  string     `json:"tenant"`
	Version *int       `json:"version"`
}

// Issue signs the actor, subject, audience, tenant and grant generation.
func (s *JWTDelegationTokens) Issue(ctx context.Context, t DelegationToken) (string, error) {
	claims := delegatedClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject: t.Subject, ID: t.ID, Audience: jwt.ClaimStrings{t.Audience},
			IssuedAt: jwt.NewNumericDate(t.IssuedAt), ExpiresAt: jwt.NewNumericDate(t.ExpiresAt),
		},
		Actor: actorClaim{t.Actor}, Tenant: t.Tenant, Version: &t.Version,
	}
	return s.signer.Sign(ctx, claims, map[string]any{"typ": delegationType})
}

// Verify authenticates only tokens of the delegated type. Always consume
// the result through DelegationExchange.Validate to check current authority.
func (s *JWTDelegationTokens) Verify(ctx context.Context, raw string, now time.Time) (DelegationToken, error) {
	c := new(delegatedClaims)
	token, err := jwt.ParseWithClaims(raw, c, s.keyfunc(ctx),
		jwt.WithTimeFunc(func() time.Time { return now }), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	if err != nil || !token.Valid || token.Method.Alg() == "none" || token.Header["typ"] != delegationType ||
		c.IssuedAt == nil || c.ExpiresAt == nil || len(c.Audience) != 1 || c.Version == nil {
		return DelegationToken{}, ErrDelegationDenied
	}
	return DelegationToken{
		Delegation: Delegation{Subject: c.Subject, Actor: c.Actor.Subject, Tenant: c.Tenant, Version: *c.Version},
		Audience:   c.Audience[0], ID: c.ID, IssuedAt: c.IssuedAt.Time, ExpiresAt: c.ExpiresAt.Time,
	}, nil
}
