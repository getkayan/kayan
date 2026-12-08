-- OAuth 2.0 / OIDC provider schema for kayan-oidc-provider/gormstore.
--
-- Track it in its own migrations table: it is a separate sequence from
-- kayan-gorm's. Every table records the tenant that wrote each row, and the
-- store adds a tenant_id predicate to every statement, so tenant_id leads the
-- indexes that statements filter on.

-- A client ID is unique within a tenant, so two tenants can each register
-- "web" without either learning the other exists.
CREATE TABLE oauth2_clients (
    id                         VARCHAR(255) NOT NULL,
    tenant_id                  VARCHAR(255) NOT NULL DEFAULT '',
    secret_hash                TEXT,
    redirect_uris              TEXT,
    grant_types                TEXT,
    scopes                     TEXT,
    app_name                   TEXT,
    token_endpoint_auth_method TEXT,
    back_channel_logout_uri    TEXT,
    post_logout_redirect_uris  TEXT,
    jwks                       TEXT,
    PRIMARY KEY (id, tenant_id)
);

CREATE TABLE oauth2_auth_codes (
    code                  VARCHAR(255) PRIMARY KEY,
    tenant_id             VARCHAR(255) NOT NULL DEFAULT '',
    client_id             VARCHAR(255) NOT NULL,
    identity_id           VARCHAR(255) NOT NULL,
    redirect_uri          TEXT,
    scopes                TEXT,
    code_challenge        TEXT,
    code_challenge_method TEXT,
    nonce                 TEXT,
    auth_time             DATETIME(6) NULL,
    acr                   TEXT,
    amr                   TEXT,
    max_age_seconds       INT NULL,
    expires_at            DATETIME(6) NOT NULL
);

CREATE INDEX idx_oauth2_auth_codes_tenant_id ON oauth2_auth_codes (tenant_id);
CREATE INDEX idx_oauth2_auth_codes_client_id ON oauth2_auth_codes (client_id);
CREATE INDEX idx_oauth2_auth_codes_identity_id ON oauth2_auth_codes (identity_id);
CREATE INDEX idx_oauth2_auth_codes_expires_at ON oauth2_auth_codes (expires_at);

-- Spent tokens are kept (used_at set) so a replay is distinguishable from an
-- unknown token; family_id is what a replay revokes.
CREATE TABLE oauth2_refresh_tokens (
    token       VARCHAR(255) PRIMARY KEY,
    tenant_id   VARCHAR(255) NOT NULL DEFAULT '',
    client_id   VARCHAR(255) NOT NULL,
    identity_id VARCHAR(255) NOT NULL,
    scopes      TEXT,
    expires_at  DATETIME(6) NOT NULL,
    family_id   VARCHAR(255) NOT NULL DEFAULT '',
    used_at     DATETIME(6) NULL
);

CREATE INDEX idx_oauth2_refresh_tokens_tenant_id ON oauth2_refresh_tokens (tenant_id);
CREATE INDEX idx_oauth2_refresh_tokens_client_id ON oauth2_refresh_tokens (client_id);
CREATE INDEX idx_oauth2_refresh_tokens_identity_id ON oauth2_refresh_tokens (identity_id);
CREATE INDEX idx_oauth2_refresh_tokens_expires_at ON oauth2_refresh_tokens (expires_at);
CREATE INDEX idx_oauth2_refresh_tokens_family_id ON oauth2_refresh_tokens (family_id);

-- user_code is unique across tenants on purpose: a user types it, and two
-- live authorizations sharing one would let an approval reach the wrong
-- device.
CREATE TABLE oauth2_device_authorizations (
    device_code         VARCHAR(255) PRIMARY KEY,
    user_code           VARCHAR(255) NOT NULL,
    client_id           VARCHAR(255) NOT NULL,
    tenant_id           VARCHAR(255) NOT NULL DEFAULT '',
    scopes              TEXT,
    expires_at          DATETIME(6) NOT NULL,
    poll_interval       BIGINT NOT NULL DEFAULT 0,
    last_polled_at      DATETIME(6) NULL,
    status              VARCHAR(255) NOT NULL,
    verification_handle VARCHAR(255) NOT NULL DEFAULT '',
    verified_by         VARCHAR(255) NOT NULL DEFAULT '',
    identity_id         VARCHAR(255) NOT NULL DEFAULT '',
    auth_nonce          TEXT,
    auth_time           DATETIME(6) NULL,
    auth_acr            TEXT,
    auth_amr            TEXT
);

CREATE UNIQUE INDEX idx_oauth2_device_authorizations_user_code ON oauth2_device_authorizations (user_code);
CREATE INDEX idx_oauth2_device_authorizations_tenant_id ON oauth2_device_authorizations (tenant_id);
CREATE INDEX idx_oauth2_device_authorizations_client_id ON oauth2_device_authorizations (client_id);
CREATE INDEX idx_oauth2_device_authorizations_expires_at ON oauth2_device_authorizations (expires_at);
CREATE INDEX idx_oauth2_device_authorizations_verification_handle ON oauth2_device_authorizations (verification_handle);
