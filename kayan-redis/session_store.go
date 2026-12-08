package redisstore

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/getkayan/kayan/core/domain"
	"github.com/getkayan/kayan/core/identity"
	"github.com/redis/go-redis/v9"
)

// Compile-time proof that the store plugs into core. Its methods once took
// no context, so it satisfied only a private copy of the interface and could
// not be handed to anything in core at all.
var (
	_ domain.SessionStorage     = (*RedisSessionStore)(nil)
	_ domain.BulkSessionStorage = (*RedisSessionStore)(nil)
)

// RedisSessionStore implements domain.SessionStorage using Redis.
type RedisSessionStore struct {
	client *redis.Client
	prefix string
	ttl    time.Duration
}

// SessionStoreOption configures a RedisSessionStore.
type SessionStoreOption func(*RedisSessionStore)

// WithSessionPrefix sets the key prefix for session data.
func WithSessionPrefix(prefix string) SessionStoreOption {
	return func(s *RedisSessionStore) { s.prefix = prefix }
}

// WithSessionTTL sets the TTL for session keys.
func WithSessionTTL(ttl time.Duration) SessionStoreOption {
	return func(s *RedisSessionStore) { s.ttl = ttl }
}

// NewRedisSessionStore creates a new Redis-backed session store.
func NewRedisSessionStore(client *redis.Client, opts ...SessionStoreOption) *RedisSessionStore {
	s := &RedisSessionStore{
		client: client,
		prefix: "kayan:session:",
		ttl:    24 * time.Hour,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Keys are partitioned by the tenant in the context, like the SSO store's:
// a session ID or refresh token issued in one tenant does not resolve in
// another.
func (s *RedisSessionStore) sessionKey(ctx context.Context, id string) string {
	return tenantPrefix(ctx, s.prefix) + id
}

func (s *RedisSessionStore) refreshKey(ctx context.Context, token string) string {
	return tenantPrefix(ctx, s.prefix) + "refresh:" + token
}

// identityKey holds the IDs of an identity's sessions, for
// DeleteSessionsByIdentity.
func (s *RedisSessionStore) identityKey(ctx context.Context, identityID string) string {
	return tenantPrefix(ctx, s.prefix) + "identity:" + identityID
}

// CreateSession stores a session in Redis as a hash with a refresh token mapping.
func (s *RedisSessionStore) CreateSession(ctx context.Context, sess *identity.Session) error {
	key := s.sessionKey(ctx, sess.ID)

	fields := map[string]any{
		"id":                 sess.ID,
		"identity_id":        sess.IdentityID,
		"refresh_token":      sess.RefreshToken,
		"expires_at":         sess.ExpiresAt.Unix(),
		"refresh_expires_at": sess.RefreshExpiresAt.Unix(),
		"issued_at":          sess.IssuedAt.Unix(),
		"active":             strconv.FormatBool(sess.Active),
	}

	pipe := s.client.TxPipeline()
	pipe.HSet(ctx, key, fields)
	pipe.Expire(ctx, key, s.ttl)
	if sess.RefreshToken != "" {
		pipe.Set(ctx, s.refreshKey(ctx, sess.RefreshToken), sess.ID, s.ttl)
	}
	if sess.IdentityID != "" {
		ik := s.identityKey(ctx, sess.IdentityID)
		pipe.SAdd(ctx, ik, sess.ID)
		pipe.Expire(ctx, ik, s.ttl)
	}

	if _, err := pipe.Exec(ctx); err != nil {
		return fmt.Errorf("kredis: create session: %w", err)
	}
	return nil
}

// GetSession retrieves a session by its ID.
func (s *RedisSessionStore) GetSession(ctx context.Context, id any) (*identity.Session, error) {
	data, err := s.client.HGetAll(ctx, s.sessionKey(ctx, fmt.Sprintf("%v", id))).Result()
	if err != nil {
		return nil, fmt.Errorf("kredis: get session: %w", err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("kredis: session not found")
	}
	return parseSession(data)
}

// GetSessionByRefreshToken looks up a session by its refresh token.
func (s *RedisSessionStore) GetSessionByRefreshToken(ctx context.Context, token string) (*identity.Session, error) {
	sessionID, err := s.client.Get(ctx, s.refreshKey(ctx, token)).Result()
	if err == redis.Nil {
		return nil, fmt.Errorf("kredis: session not found for refresh token")
	}
	if err != nil {
		return nil, fmt.Errorf("kredis: get refresh token: %w", err)
	}
	return s.GetSession(ctx, sessionID)
}

// DeleteSession removes a session and its refresh token mapping.
func (s *RedisSessionStore) DeleteSession(ctx context.Context, id any) error {
	sessionID := fmt.Sprintf("%v", id)
	key := s.sessionKey(ctx, sessionID)

	// Read what to clean up before deleting the hash.
	data, err := s.client.HMGet(ctx, key, "refresh_token", "identity_id").Result()
	if err != nil {
		return fmt.Errorf("kredis: delete session: %w", err)
	}

	pipe := s.client.TxPipeline()
	pipe.Del(ctx, key)
	if rt, _ := data[0].(string); rt != "" {
		pipe.Del(ctx, s.refreshKey(ctx, rt))
	}
	if identityID, _ := data[1].(string); identityID != "" {
		pipe.SRem(ctx, s.identityKey(ctx, identityID), sessionID)
	}
	if _, err := pipe.Exec(ctx); err != nil {
		return fmt.Errorf("kredis: delete session: %w", err)
	}
	return nil
}

// DeleteSessionsByIdentity removes every session of an identity in the
// caller's tenant, so a password reset or an account takeover response can
// end the sessions an attacker holds.
func (s *RedisSessionStore) DeleteSessionsByIdentity(ctx context.Context, identityID any) error {
	ik := s.identityKey(ctx, fmt.Sprintf("%v", identityID))
	ids, err := s.client.SMembers(ctx, ik).Result()
	if err != nil {
		return fmt.Errorf("kredis: list identity sessions: %w", err)
	}
	for _, id := range ids {
		if err := s.DeleteSession(ctx, id); err != nil {
			return err
		}
	}
	if err := s.client.Del(ctx, ik).Err(); err != nil {
		return fmt.Errorf("kredis: delete identity sessions: %w", err)
	}
	return nil
}

func parseSession(data map[string]string) (*identity.Session, error) {
	expiresAt, _ := strconv.ParseInt(data["expires_at"], 10, 64)
	refreshExpiresAt, _ := strconv.ParseInt(data["refresh_expires_at"], 10, 64)
	issuedAt, _ := strconv.ParseInt(data["issued_at"], 10, 64)
	active, _ := strconv.ParseBool(data["active"])

	return &identity.Session{
		ID:               data["id"],
		IdentityID:       data["identity_id"],
		RefreshToken:     data["refresh_token"],
		ExpiresAt:        time.Unix(expiresAt, 0),
		RefreshExpiresAt: time.Unix(refreshExpiresAt, 0),
		IssuedAt:         time.Unix(issuedAt, 0),
		Active:           active,
	}, nil
}
