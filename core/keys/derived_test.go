package keys

import (
	"bytes"
	"errors"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestDerivedHS256Provider(t *testing.T) {
	ctx := t.Context()
	master := bytes.Repeat([]byte{0x2a}, 32)
	if _, err := NewDerivedHS256Provider(master[:31], "a"); !errors.Is(err, ErrInvalidKey) {
		t.Fatal("short master", err)
	}
	if _, err := NewDerivedHS256Provider(master, " "); !errors.Is(err, ErrInvalidKey) {
		t.Fatal("empty purpose", err)
	}
	a, err := NewDerivedHS256Provider(master, "a")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := NewJWTSigner(a).Sign(ctx, jwt.MapClaims{"sub": "abc"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range []string{"a", "b"} {
		p, err := NewDerivedHS256Provider(master, purpose)
		if err != nil {
			t.Fatal(err)
		}
		_, err = jwt.Parse(raw, Verifier(p)(ctx))
		if purpose == "a" && err != nil {
			t.Fatal(err)
		}
		if purpose == "b" && !errors.Is(err, jwt.ErrTokenSignatureInvalid) {
			t.Fatal("wrong purpose", err)
		}
	}
	plain := NewStaticProvider(&Key{KID: "derived-v1", Method: jwt.SigningMethodHS256, Private: master})
	if _, err := jwt.Parse(raw, Verifier(plain)(ctx)); !errors.Is(err, jwt.ErrTokenSignatureInvalid) {
		t.Fatal("master reused directly", err)
	}
}
