package redisstore

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/getkayan/kayan/core/identity"
	"github.com/getkayan/kayan/core/tenant"
	"github.com/redis/go-redis/v9"
)

func setupTestSessionStore(t *testing.T) (*RedisSessionStore, *miniredis.Miniredis) {
	t.Helper()
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("failed to start miniredis: %v", err)
	}
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	store := NewRedisSessionStore(client, WithSessionTTL(10*time.Minute))
	return store, mr
}

var ctx = context.Background()

func testSession() *identity.Session {
	now := time.Now().Truncate(time.Second)
	return &identity.Session{
		ID:               "sess-123",
		IdentityID:       "user-456",
		RefreshToken:     "rt-abc",
		ExpiresAt:        now.Add(1 * time.Hour),
		RefreshExpiresAt: now.Add(24 * time.Hour),
		IssuedAt:         now,
		Active:           true,
	}
}

func TestRedisSessionStore_CreateAndGet(t *testing.T) {
	store, mr := setupTestSessionStore(t)
	defer mr.Close()

	sess := testSession()
	if err := store.CreateSession(ctx, sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	got, err := store.GetSession(ctx, "sess-123")
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if got.ID != sess.ID {
		t.Fatalf("expected ID %q, got %q", sess.ID, got.ID)
	}
	if got.IdentityID != sess.IdentityID {
		t.Fatalf("expected IdentityID %q, got %q", sess.IdentityID, got.IdentityID)
	}
	if !got.Active {
		t.Fatal("expected session to be active")
	}
}

func TestRedisSessionStore_GetByRefreshToken(t *testing.T) {
	store, mr := setupTestSessionStore(t)
	defer mr.Close()

	sess := testSession()
	store.CreateSession(ctx, sess)

	got, err := store.GetSessionByRefreshToken(ctx, "rt-abc")
	if err != nil {
		t.Fatalf("GetSessionByRefreshToken: %v", err)
	}
	if got.ID != "sess-123" {
		t.Fatalf("expected ID 'sess-123', got %q", got.ID)
	}
}

func TestRedisSessionStore_Delete(t *testing.T) {
	store, mr := setupTestSessionStore(t)
	defer mr.Close()

	sess := testSession()
	store.CreateSession(ctx, sess)

	if err := store.DeleteSession(ctx, "sess-123"); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}

	_, err := store.GetSession(ctx, "sess-123")
	if err == nil {
		t.Fatal("expected error after delete")
	}

	_, err = store.GetSessionByRefreshToken(ctx, "rt-abc")
	if err == nil {
		t.Fatal("expected error for deleted refresh token")
	}
}

func TestRedisSessionStore_GetNonExistent(t *testing.T) {
	store, mr := setupTestSessionStore(t)
	defer mr.Close()

	_, err := store.GetSession(ctx, "nonexistent")
	if err == nil {
		t.Fatal("expected error for nonexistent session")
	}
}

func TestRedisSessionStore_TTLExpiry(t *testing.T) {
	store, mr := setupTestSessionStore(t)
	defer mr.Close()

	sess := testSession()
	store.CreateSession(ctx, sess)

	// Fast-forward past the TTL
	mr.FastForward(11 * time.Minute)

	_, err := store.GetSession(ctx, "sess-123")
	if err == nil {
		t.Fatal("expected session to be expired")
	}
}

// TestRedisSessionsAreTenantScoped: a session ID or refresh token issued in
// one tenant must not resolve in another, and an identity ID shared across
// tenants must not let one tenant end the other's sessions.
func TestRedisSessionsAreTenantScoped(t *testing.T) {
	store, mr := setupTestSessionStore(t)
	defer mr.Close()
	ctxA := tenant.WithTenantID(context.Background(), "tenant-a")
	ctxB := tenant.WithTenantID(context.Background(), "tenant-b")

	if err := store.CreateSession(ctxA, testSession()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetSession(ctxB, "sess-123"); err == nil {
		t.Fatal("tenant-b resolved tenant-a's session ID")
	}
	if _, err := store.GetSessionByRefreshToken(ctxB, "rt-abc"); err == nil {
		t.Fatal("tenant-b redeemed tenant-a's refresh token")
	}
	if err := store.DeleteSessionsByIdentity(ctxB, "user-456"); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteSession(ctxB, "sess-123"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetSession(ctxA, "sess-123"); err != nil {
		t.Fatalf("tenant-b removed tenant-a's session: %v", err)
	}
}

func TestRedisSessionStore_DeleteSessionsByIdentity(t *testing.T) {
	store, mr := setupTestSessionStore(t)
	defer mr.Close()

	for _, id := range []string{"s1", "s2"} {
		sess := testSession()
		sess.ID, sess.RefreshToken = id, "rt-"+id
		if err := store.CreateSession(ctx, sess); err != nil {
			t.Fatal(err)
		}
	}
	other := testSession()
	other.ID, other.IdentityID, other.RefreshToken = "s3", "someone-else", "rt-s3"
	if err := store.CreateSession(ctx, other); err != nil {
		t.Fatal(err)
	}

	if err := store.DeleteSessionsByIdentity(ctx, "user-456"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"s1", "s2"} {
		if _, err := store.GetSession(ctx, id); err == nil {
			t.Errorf("session %s survived", id)
		}
		if _, err := store.GetSessionByRefreshToken(ctx, "rt-"+id); err == nil {
			t.Errorf("refresh token of %s survived", id)
		}
	}
	if _, err := store.GetSession(ctx, "s3"); err != nil {
		t.Fatalf("another identity's session was removed: %v", err)
	}
}
