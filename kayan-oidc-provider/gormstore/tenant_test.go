package gormstore

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/getkayan/kayan/core/tenant"
	"github.com/getkayan/kayan/kayan-oidc-provider/oauth2"
	"gorm.io/gorm"
)

// These are cross-tenant tests. Clients, authorization codes, and refresh
// tokens carried no tenant, so in a multi-tenant deployment every tenant's
// token endpoint answered for every other tenant's credentials. A code issued
// after a sign-in in tenant A could be redeemed at tenant B's token endpoint,
// which minted a token under B's issuer for an identity ID that only means
// something in A.

var (
	ctxTenantA = tenant.WithTenantID(context.Background(), "tenant-a")
	ctxTenantB = tenant.WithTenantID(context.Background(), "tenant-b")
)

func TestClientsAreTenantScoped(t *testing.T) {
	web := func(name string) *oauth2.Client {
		return &oauth2.Client{ID: "web", AppName: name, RedirectURIs: []string{"https://" + name + ".test/cb"}}
	}

	t.Run("another tenant's client is unknown here", func(t *testing.T) {
		repo := setupRepo(t)
		if err := repo.CreateClient(ctxTenantA, web("a")); err != nil {
			t.Fatal(err)
		}
		if got, err := repo.GetClient(ctxTenantB, "web"); err == nil {
			t.Fatalf("tenant-b resolved tenant-a's client: %+v", got)
		}
		if got, err := repo.GetClient(context.Background(), "web"); err == nil {
			t.Fatalf("a context with no tenant resolved tenant-a's client: %+v", got)
		}
	})

	t.Run("two tenants can register the same client id", func(t *testing.T) {
		repo := setupRepo(t)
		if err := repo.CreateClient(ctxTenantA, web("a")); err != nil {
			t.Fatal(err)
		}
		if err := repo.CreateClient(ctxTenantB, web("b")); err != nil {
			t.Fatalf("tenant-b registering its own web client: %v", err)
		}
		for ctx, want := range map[context.Context]string{ctxTenantA: "a", ctxTenantB: "b"} {
			got, err := repo.GetClient(ctx, "web")
			if err != nil {
				t.Fatal(err)
			}
			if got.AppName != want {
				t.Fatalf("resolved %q's client, want %q's", got.AppName, want)
			}
		}
	})

	t.Run("listing and deleting stay in their tenant", func(t *testing.T) {
		repo := setupRepo(t)
		if err := repo.CreateClient(ctxTenantA, web("a")); err != nil {
			t.Fatal(err)
		}
		// Back-channel logout lists clients to notify. Listing across tenants
		// told every tenant's relying parties about this tenant's logouts.
		if got, err := repo.ListClients(ctxTenantB); err != nil || len(got) != 0 {
			t.Fatalf("tenant-b listed %d clients (err %v), want none", len(got), err)
		}
		if err := repo.DeleteClient(ctxTenantB, "web"); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.GetClient(ctxTenantA, "web"); err != nil {
			t.Fatalf("tenant-b deleted tenant-a's client: %v", err)
		}
	})

	t.Run("system context spans tenants", func(t *testing.T) {
		repo := setupRepo(t)
		_ = repo.CreateClient(ctxTenantA, web("a"))
		_ = repo.CreateClient(ctxTenantB, web("b"))
		got, err := repo.ListClients(tenant.WithSystemContext(context.Background()))
		if err != nil || len(got) != 2 {
			t.Fatalf("system listed %d clients (err %v), want 2", len(got), err)
		}
	})
}

func TestAuthCodesAreTenantScoped(t *testing.T) {
	code := func(identity string) *oauth2.AuthCode {
		return &oauth2.AuthCode{Code: "code-1", ClientID: "web", IdentityID: identity, ExpiresAt: time.Now().Add(time.Minute)}
	}

	t.Run("another tenant's code cannot be read", func(t *testing.T) {
		repo := setupRepo(t)
		if err := repo.SaveAuthCode(ctxTenantA, code("alice")); err != nil {
			t.Fatal(err)
		}
		if got, err := repo.GetAuthCode(ctxTenantB, "code-1"); err == nil {
			t.Fatalf("tenant-b redeemed tenant-a's code for %q", got.IdentityID)
		}
	})

	t.Run("another tenant cannot delete it", func(t *testing.T) {
		repo := setupRepo(t)
		_ = repo.SaveAuthCode(ctxTenantA, code("alice"))
		if err := repo.DeleteAuthCode(ctxTenantB, "code-1"); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.GetAuthCode(ctxTenantA, "code-1"); err != nil {
			t.Fatalf("tenant-b deleted tenant-a's code: %v", err)
		}
	})

	// Save upserted on the code: a colliding write from another tenant
	// replaced the row, identity and all, and moved it into that tenant.
	t.Run("a colliding save does not take the code over", func(t *testing.T) {
		repo := setupRepo(t)
		_ = repo.SaveAuthCode(ctxTenantA, code("alice"))
		if err := repo.SaveAuthCode(ctxTenantB, code("mallory")); err == nil {
			t.Fatal("a second save of the same code succeeded")
		}
		got, err := repo.GetAuthCode(ctxTenantA, "code-1")
		if err != nil {
			t.Fatalf("tenant-a's code is gone: %v", err)
		}
		if got.IdentityID != "alice" {
			t.Fatalf("tenant-a's code now names %q", got.IdentityID)
		}
	})
}

func TestRefreshTokensAreTenantScoped(t *testing.T) {
	token := func() *oauth2.RefreshToken {
		return &oauth2.RefreshToken{Token: "rt-1", ClientID: "web", IdentityID: "alice", FamilyID: "fam-1", ExpiresAt: time.Now().Add(time.Hour)}
	}
	setup := func(t *testing.T) *OAuth2Repository {
		t.Helper()
		repo := setupRepo(t)
		if err := repo.SaveRefreshToken(ctxTenantA, token()); err != nil {
			t.Fatal(err)
		}
		return repo
	}
	stillLive := func(t *testing.T, repo *OAuth2Repository) {
		t.Helper()
		got, err := repo.GetRefreshToken(ctxTenantA, "rt-1")
		if err != nil {
			t.Fatalf("tenant-a's token is gone: %v", err)
		}
		if got.IsUsed() {
			t.Fatal("tenant-b marked tenant-a's token used")
		}
	}

	t.Run("another tenant's token cannot be read", func(t *testing.T) {
		repo := setup(t)
		if got, err := repo.GetRefreshToken(ctxTenantB, "rt-1"); err == nil {
			t.Fatalf("tenant-b redeemed tenant-a's refresh token for %q", got.IdentityID)
		}
	})

	t.Run("another tenant cannot mark it used", func(t *testing.T) {
		repo := setup(t)
		if err := repo.MarkRefreshTokenUsed(ctxTenantB, "rt-1", time.Now()); !errors.Is(err, gorm.ErrRecordNotFound) {
			t.Fatalf("error = %v, want gorm.ErrRecordNotFound", err)
		}
		stillLive(t, repo)
	})

	t.Run("another tenant cannot delete it or revoke its family", func(t *testing.T) {
		repo := setup(t)
		if err := repo.DeleteRefreshToken(ctxTenantB, "rt-1"); err != nil {
			t.Fatal(err)
		}
		if err := repo.RevokeFamily(ctxTenantB, "fam-1"); err != nil {
			t.Fatal(err)
		}
		stillLive(t, repo)
	})

	t.Run("expiry cleanup spans tenants", func(t *testing.T) {
		repo := setup(t)
		n, err := repo.DeleteExpiredRefreshTokens(ctxTenantB, time.Now().Add(2*time.Hour))
		if err != nil || n != 1 {
			t.Fatalf("purged %d (err %v), want tenant-a's expired token", n, err)
		}
	})
}

func TestDeviceCodesAreTenantScoped(t *testing.T) {
	repo := setupRepo(t)
	a := pendingDevice("dc", "BBBBBBBB")
	a.TenantID = "tenant-a"
	if err := repo.SaveDeviceAuthorization(ctxTenantA, a, deviceNow); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.BeginDeviceVerification(ctxTenantA, "BBBBBBBB", "tenant-a", "h", "alice", deviceNow); err != nil {
		t.Fatal(err)
	}
	if err := repo.CompleteDeviceAuthorization(ctxTenantA, "h", "alice", oauth2.DeviceAuthorizationApproved, oauth2.AuthenticationInfo{}, deviceNow); err != nil {
		t.Fatal(err)
	}

	if _, _, err := repo.PollDeviceAuthorization(ctxTenantB, "dc", "tv", deviceNow); !errors.Is(err, oauth2.ErrDeviceAuthorizationNotFound) {
		t.Fatalf("tenant-b polled tenant-a's device code: err = %v", err)
	}
	if _, err := repo.ConsumeDeviceAuthorization(ctxTenantB, "dc", "tv", deviceNow); !errors.Is(err, oauth2.ErrDeviceAuthorizationNotFound) {
		t.Fatalf("tenant-b consumed tenant-a's approved device code: err = %v", err)
	}
	if _, err := repo.ConsumeDeviceAuthorization(ctxTenantA, "dc", "tv", deviceNow); err != nil {
		t.Fatalf("tenant-a's own consume after tenant-b's attempts: %v", err)
	}
}

// TestCodeIsNotRedeemableAtAnotherTenantsTokenEndpoint is the end-to-end
// shape of the attack: both tenants run the same relying party under the same
// client ID, and a code from a sign-in in one is presented at the other.
func TestCodeIsNotRedeemableAtAnotherTenantsTokenEndpoint(t *testing.T) {
	f := newE2E(t)
	client, err := f.repo.GetClient(context.Background(), e2eClient)
	if err != nil {
		t.Fatal(err)
	}
	for _, ctx := range []context.Context{ctxTenantA, ctxTenantB} {
		if err := f.repo.CreateClient(ctx, client); err != nil {
			t.Fatalf("register client: %v", err)
		}
	}

	verifier, challenge := pkce()
	req, err := f.provider.ParseAuthorizeRequest(ctxTenantA, url.Values{
		"client_id":             {e2eClient},
		"redirect_uri":          {e2eRedirect},
		"response_type":         {oauth2.ResponseTypeCode},
		"scope":                 {"openid"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	})
	if err != nil {
		t.Fatalf("ParseAuthorizeRequest: %v", err)
	}
	code, err := f.provider.GenerateAuthCodeForAuthentication(ctxTenantA, req, e2eSubject,
		oauth2.AuthenticationInfo{AuthTime: time.Now()})
	if err != nil {
		t.Fatalf("GenerateAuthCodeForAuthentication: %v", err)
	}

	if tokens, err := f.provider.Exchange(ctxTenantB, code, e2eClient, e2eSecret, e2eRedirect, verifier); err == nil {
		t.Fatalf("tenant-b's token endpoint redeemed tenant-a's code: access token %q", tokens.AccessToken)
	}
	tokens, err := f.provider.Exchange(ctxTenantA, code, e2eClient, e2eSecret, e2eRedirect, verifier)
	if err != nil {
		t.Fatalf("tenant-a's own exchange: %v", err)
	}

	if _, err := f.provider.Refresh(ctxTenantB, tokens.RefreshToken, e2eClient, e2eSecret); err == nil {
		t.Fatal("tenant-b's token endpoint redeemed tenant-a's refresh token")
	}
}
