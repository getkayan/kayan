package keys

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// NewDerivedHS256Provider derives a purpose-specific symmetric key from a
// high-entropy master secret. Use different purpose strings for distinct
// token classes. Changing the master invalidates tokens unless the previous
// key is retained separately. Use NewStaticProvider for asymmetric keys.
func NewDerivedHS256Provider(master []byte, purpose string) (*StaticProvider, error) {
	if len(master) < 32 || strings.TrimSpace(purpose) == "" {
		return nil, fmt.Errorf("%w: supply a master secret of at least 32 bytes and a distinct purpose", ErrInvalidKey)
	}
	secret, err := hkdf.Key(sha256.New, master, nil, "kayan/keys/hs256/v1/"+purpose, 32)
	if err != nil {
		return nil, fmt.Errorf("keys: derive signing key: %w", err)
	}
	return NewStaticProviderWithError(&Key{KID: "derived-v1", Method: jwt.SigningMethodHS256, Private: secret})
}

// Verifier binds a provider to Keyfunc while preserving each request's
// context and the provider's current verification keys across rotations.
func Verifier(p Provider) func(context.Context) jwt.Keyfunc {
	if p == nil {
		return nil
	}
	return func(ctx context.Context) jwt.Keyfunc { return Keyfunc(ctx, p) }
}
