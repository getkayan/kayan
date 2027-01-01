# Changelog

All notable changes to Kayan will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.0] - 2027-01-01

### Added

- [Delegated access](docs/concepts/sessions.md#delegated-access) lets an
  authenticated actor use a standing grant for one subject, tenant and
  audience. The exchange validates the live grant on every use. Applications
  supply their own model, store and authorization rules. The default lifetime
  is five minutes. Clock, identifier generator, token strategy, policy and
  outcome observer are configurable.
- `session.NewJWTDelegationTokens` accepts a signer and verification lookup.
  `keys.Verifier` supports rotating providers. `keys.NewDerivedHS256Provider`
  derives a separate symmetric key for each application-defined purpose.
  Existing sessions and login methods are unchanged.

## [0.5.0] - 2026-12-08

### Security

- `LockoutStrategy`, `RateLimitStrategy`, and the recovery manager's rate
  limit keyed their counters by the identifier alone, so failed sign-ins for a
  username in one tenant locked out the same username in every other tenant,
  and one tenant's traffic spent another's limit. Default keys now carry the
  tenant; a context with no tenant keeps the old key. A custom `KeyFunc` is
  used as given.
- The Redis SSO store keyed sessions by identity ID with no tenant, so a user
  signing in to one tenant joined the SSO session of the user with the same ID
  in another. Keys are now partitioned by tenant. SSO sessions live at the
  upgrade are not found afterwards.
- `RedisSessionStore` keys are partitioned by tenant, so a session ID or
  refresh token from one tenant does not resolve in another.

### Fixed

- `RedisSessionStore` methods took no `context.Context`, so the store did not
  implement `domain.SessionStorage` and could not be used with core at all,
  although the documentation said it did. **Breaking:** every method now takes
  a context. It also implements `domain.BulkSessionStorage`
  (`DeleteSessionsByIdentity`), so a password reset can end a user's other
  sessions.

## [0.4.0] - 2026-12-08

### Security

- Tenant isolation in `kayan-gorm` is enforced instead of assumed. An upsert
  (`db.Save` of an existing ID, `clause.OnConflict`) from one tenant could
  overwrite another tenant's row and move it into the caller's tenant; it now
  fails with `tenant.ErrCrossTenant` on every dialect, atomically -- including
  MySQL, where `ON DUPLICATE KEY UPDATE` takes no `WHERE` and each assignment
  is now conditional on the row's owner. `Table(...)` with a map destination,
  `Count`, `Pluck`, and `Updates` reached scoped tables unscoped; raw SQL,
  string joins, and subqueries naming a scoped table ran with no tenant
  predicate. The first group is now scoped and the second refused with
  `ErrUnscopableQuery` (run them under `tenant.WithSystemContext`). A struct
  with no tenant field mapped onto a scoped table is refused with
  `ErrUnscopedModel`, and an insert under a system context must name its
  tenant.
- A database that never declared its tenancy ran every repository unscoped
  with nothing failing. **Breaking:** every database must call
  `RegisterTenantIsolation` or `RegisterSingleTenant`; until it does, scoped
  statements fail with `ErrTenantIsolationNotRegistered`.
- ReBAC relation tuples carried no tenant, so a grant written in one tenant
  answered `TupleExists` in every other, and revoking it in one revoked it in
  all. Tuples are now tenant-scoped, and the model uses the `relation_tuples`
  table the versioned migrations create -- it used `rebac_relation_tuples`,
  so ReBAC had no storage on the documented production path.
- The `kayan-oidc-provider` GORM store scopes clients, authorization codes,
  refresh tokens, and device codes by tenant. A code issued after a sign-in in
  one tenant could be redeemed at another tenant's token endpoint, minting a
  token for an identity that tenant never authenticated. **Breaking:** rows
  written before the upgrade have an empty tenant; multi-tenant deployments
  must re-register clients under their tenants.
- The `kayan-scim` GORM store scopes users and groups by tenant, including the
  sorted listings. A provisioning connector in one tenant read, renamed, and
  deleted every other tenant's directory. **Breaking:** multi-tenant
  deployments must set `scim.MapperConfig.TenantField`; user operations that
  carry a tenant without it fail with `gormstore.ErrTenantFieldUnmapped`.
- SCIM filters on MySQL quoted columns with double quotes, which MySQL reads
  as string literals: `eq` matched nothing, and `ne` and `pr` returned the
  whole directory. Columns are now quoted by the connected dialect.

- `kayan-ldap` StartTLS works against real directories. go-ldap's StartTLS
  passes the TLS config to `tls.Client`, which does not derive `ServerName`
  from the address, so every StartTLS handshake failed with "either ServerName
  or InsecureSkipVerify must be specified". It failed closed, but the obvious
  workarounds were the danger: `WithInsecureSkipVerify`, which hands every
  service and user password to anyone who can answer for the address, or one
  `ServerName` in the shared config, which pins a single hostname across every
  failover host. Each dial now verifies the host actually dialed, on a cloned
  config.
- WebAuthn attestation policies now verify what they claimed to.
  `RequireTrustedAttestation` refused the formats `none` and `self`, but the
  WebAuthn library reports the statement format (`packed`, `tpm`, ...), never
  the attestation type, so packed self-attestation passed as trusted.
  No certificate chain was verified against any root, so a software
  authenticator could mint its own CA, claim a listed AAGUID, and pass
  `AllowedAuthenticators` -- which also accepted a client-chosen AAGUID under
  format `none`. Kayan now verifies the x5c chain against roots supplied per
  AAGUID through the new `WebAuthnConfig.AttestationRoots`, at the strategy's
  clock, and reports it as `AttestationInfo.ChainVerified`; both policies
  require it. **Breaking:** with either policy configured and no
  `AttestationRoots`, every registration is refused -- the policy was not
  enforcing anything before. `AttestationSelf`, `AttestationBasic`, and
  `AttestationAttCA` are deprecated; no registration ever produced them.
- `scim.Manager` never returns a user's password, and refuses to filter or sort
  on it. Every read and write returned whatever storage held, so a deployment
  mapping `password` to its hash column served the bcrypt hash on every
  `GET /Users`, and create and update echoed the plaintext from the request.
  Redaction alone left an oracle: `filter=password sw "$2a$10$A"` recovers the
  hash a character at a time through `totalResults`, and `sortBy=password`
  leaks its ordering. Both are now refused with `ErrAttributeNotQueryable`.
- `oauth2.Provider.Introspect` no longer accepts ID tokens as access tokens.
  Both are signed with the same keys and carry iss, sub, aud, exp, and iat, so
  any relying party holding a user's ID token could present it as a bearer
  token -- at UserInfo, or to a resource server that introspects -- and have it
  accepted as that user. Access tokens now carry `typ: at+jwt` (RFC 9068) and
  `Introspect` requires it, along with this provider's issuer. A revocation
  store error was read as "not revoked", reactivating revoked tokens while the
  store was down; it is now returned as `server_error`. **Breaking:** access
  tokens issued before the upgrade carry no `typ` and introspect as inactive
  (they expire within the hour), and `Introspect` can now return an error.
- The SAML identity provider validates AuthnRequests, and requires them to be
  signed. `HandleSSORequest` decoded the request, ignored any signature, and
  never checked `Destination`, `AssertionConsumerServiceURL`, or
  `ProtocolBinding`; with no `AuthenticateUser` hook it issued a signed
  assertion without authenticating anyone, and an identity with no ID produced
  an assertion with an empty NameID. Redirect-bound requests were base64-decoded
  without being inflated, so the HTTP-Redirect binding the metadata advertised
  did not work. **Breaking:** `HandleSSORequest` and `IdPHooks.AuthenticateUser`
  are replaced by `ParseRedirectAuthnRequest`, `ParsePostAuthnRequest`, and
  `BuildResponse`, which leave transport and sign-in to the caller. Unsigned
  requests are refused with `ErrAuthnRequestNotSigned` unless the registration
  sets `AllowUnsignedAuthnRequests`; an empty subject is refused with
  `ErrNoSubject`. Metadata now advertises `WantAuthnRequestsSigned="true"`.
- The OAuth 2.0 authorization endpoint and the pushed authorization request
  endpoint refuse the `request` parameter with `request_not_supported`
  (`oauth2.ErrRequestNotSupported`). Request objects are not implemented, and
  the parameter was silently ignored: a client sending parameters both on the
  URL and in a signed request object had its request run on the unsigned
  copies, which anyone in the redirect path can rewrite.
- `LoginManager.VerifyMFA` now enforces TOTP replay protection. It verified
  statelessly, so a second-factor code seen once could complete MFA again for
  the rest of its 90-second window. It now records the matched time step
  through a `TOTPReplayGuard` and refuses a reused code with `ErrTOTPReplay`.
  **Breaking:** build the manager with `flow.WithTOTPReplayGuard(guard)` (any
  `TOTPRepository` qualifies); without one, `VerifyMFA` refuses every code
  with `ErrTOTPReplayGuardRequired`.
- `RecoveryCodeStrategy` accepts any of the user's unused recovery codes. It
  compared the presented code with a single record from the store, so every
  other valid code was refused, and which one worked depended on the store's
  ordering. **Breaking:** `RecoveryCodeRepository.FindUnusedRecoveryCode`
  is replaced by `FindUnusedRecoveryCodes`, which returns every unused record.
  A storage error is now reported rather than read as "no codes remaining".

- `OTPStrategy` binds a code to the identity it was issued to. Codes were
  stored and looked up by the code alone: two identities drawing the same code
  collided (kayan-gorm and the memory store overwrote the first with the
  second, so its owner's code stopped working), and a guess under any
  identifier spent whichever identity held that code. Codes are now stored
  under `sha256(identityID + "\x00" + code)`, `Authenticate` resolves the
  identifier before consuming, and only that identity's code can match.
  Codes issued before upgrading stop working; they expire within the TTL
  anyway. The `AuthToken` returned by `Initiate` carries the store key, not
  the code.

### Added

- Optional PostgreSQL row-level security for tenant isolation:
  `gormstore.RowLevelSecurityMigrations()` and
  `gormstore.EnableRowLevelSecurity`, which verifies the policies and refuses
  superuser or `BYPASSRLS` roles. The OAuth and SCIM stores ship their own
  policy migrations and `RowLevelSecurityTables()` for it to verify.
- Versioned migrations for the `kayan-oidc-provider` and `kayan-scim` GORM
  stores (`gormstore.Migrations(dialect)` in each), for PostgreSQL, MySQL, and
  SQLite.

- OAuth 2.0 device authorization grant (RFC 8628): `WithDeviceAuthorization`,
  `RequestDeviceAuthorization`, `VerifyUserCode`,
  `ApproveDeviceAuthorization` / `DenyDeviceAuthorization`, `DeviceToken`, and
  `MemoryDeviceAuthorizationStore`. Clients must list the grant explicitly;
  user-code attempts are bounded per identity and per deployment with a
  required limiter that fails closed; approval takes a single-use handle
  rather than the user code; polling and `slow_down` are atomic and bound to
  the client; codes are tenant-scoped. Discovery advertises
  `device_authorization_endpoint` and the grant only through
  `oidc.WithDeviceAuthorizationSupport`, and refuses a configuration that
  names either without a provider serving it. `gormstore.OAuth2Repository`
  implements `DeviceAuthorizationStore` (table `oauth2_device_authorizations`).
- OAuth 2.0 loopback redirects for native apps (RFC 8252 section 7.3). A
  client registering `http://127.0.0.1/callback` or `http://[::1]/callback` may
  redirect to that URI on any port, so a CLI can listen on an ephemeral port
  and sign in through the browser with PKCE. Only the port may vary; the code
  is bound to the exact URI it was issued for, and `localhost` keeps exact
  matching.
- `saml.IdentityProvider.BuildErrorResponse` answers an AuthnRequest with a
  signed failure and no assertion (`StatusNoPassive`, `StatusAuthnFailed`,
  `StatusNoAuthnContext`, `StatusRequestDenied`), so a passive request with no
  session can be honoured instead of left unanswered. `StatusCode` gained an
  optional nested `StatusCode`, and the service provider reports the
  second-level code when a response fails.
- `domain.IdentityTokenRevoker`, implemented by kayan-gorm and kayan-testing's
  `MemoryStore`. With it, `OTPStrategy` keeps one live code per identity and a
  wrong guess spends the code, allowing one try per code issued.
- `flow.TOTPReplayGuard`, `flow.WithTOTPReplayGuard` and
  `TOTPStrategy.VerifyAndSpend` for verifying a TOTP second factor with
  replay protection.

- Tenant resource governance with per-tenant and global rate/concurrency
  budgets, fail-closed policy resolution, expiring renewable leases, and
  rollback of partially acquired capacity.
- Atomic Redis concurrency enforcement and OpenTelemetry governance metrics.

### Changed

- The `kayan-oidc-provider` GORM store works on MySQL: unset times are stored
  as NULL instead of `0000-00-00`, which strict mode rejects, so the device
  grant failed at its first step.
- SCIM user listings count and page inside one transaction, which row-level
  security requires and which keeps `totalResults` consistent with the page.

- Redis rate windows use Redis server time and random members, preventing
  application-replica clock skew and same-millisecond collisions from changing
  distributed limits.
- Redis concurrency leases use Redis server time, preventing application
  replica clock skew from shortening or extending shared capacity reservations.

## [0.3.0] - 2026-09-02

### Added
- CONTRIBUTING.md with development guidelines
- CODE_OF_CONDUCT.md (Contributor Covenant v2.1)
- SECURITY.md with vulnerability reporting process
- GitHub issue and PR templates
- `kayan-gorm.NewAdminStores` for persistent user, session, role, and audit
  administration over the same tables used by authentication and RBAC.
- `flow.WithQuickAudit` to persist registration and login outcomes from
  `PasswordAuth`.
- A tested PostgreSQL/Redis production wiring reference for users, login,
  revocable sessions, roles, permissions, audit, and administration.

### Changed
- `admin.Manager.CreateUser` now provisions a supplied password and initial
  roles atomically through `UserProvisioningStore`; it returns
  `ErrNotConfigured` instead of silently discarding either value.
- `LoginManager` refuses locked, inactive, and pending identities implementing
  `IdentityStateSource`, and the default identity implements that contract.
- Disabling a user through the GORM admin store revokes all database sessions
  in the same transaction.

## Unreleased 1.0 Roadmap (Not Yet Shipped)

### Breaking changes from the historical 0.1 development release

- Replaced the `kgorm` module path with the optional `kayan-gorm` adapter.
- Split protocols and infrastructure dependencies out of `core`.
- Added atomic `TokenStore.ConsumeToken` and atomic SSO storage contracts.
- Replaced the social-login OAuth placeholder with the transport-neutral
  `flow.OIDCClient` PKCE contract.
- Made OIDC-provider audit configuration explicit and observable.
- `JWTStrategy.Delete` now returns an error when no revocation store is
  configured, instead of reporting a successful logout that did not end the
  session. Configure one with `WithRevocationStore`.
- JWT revocation is keyed on the session id rather than on the token string,
  so revoking a session also ends its refresh token.
- `JWTStrategy.Refresh` checks revocation and revokes the token it spends, so
  a refresh token is single use and a revoked session cannot be refreshed.
- Tenant isolation now covers identities, credentials, sessions, auth tokens,
  and audit events in `kayan-gorm`. Multi-tenant deployments whose identity
  model is supplied by the application must implement `tenant.Scoped` on it.
- `OTPStrategy.Authenticate` requires the code to belong to the identifier
  presenting it; a code issued to one account no longer authenticates another.
- OIDC account linking requires a `email_verified` claim that is boolean true.
- `LoginManager.Authenticate` returns a nil identity with `*MFARequiredError`
  when a second factor is outstanding. The pending identity is reachable with
  `flow.MFAIdentityFrom(err)`; `errors.Is(err, ErrMFARequired)` still works.
- Login success is audited and dispatched after post-hooks run, so a login a
  post-hook denies is no longer recorded as successful.
- `flow.PasswordAuth` installs account lockout by default. Tune it with
  `WithLockout`/`WithLockoutStore`, or opt out explicitly with
  `WithoutLockout`.
- Sessions can be revoked in bulk: `JWTStrategy.RevokeAll` and
  `DatabaseStrategy.RevokeAll`, backed by the new
  `session.IdentityRevocationStore` and `domain.BulkSessionStorage`.
- `RecoveryManager` ends the identity's other sessions on a successful
  password reset when a revoker is supplied with
  `WithRecoverySessionRevoker`.
- `session.Manager.Rotate` issues a new session and ends the one the request
  arrived with. Use it on login and after any step-up; `Create` alone leaves
  the previous session live.
- Removed `flow.OIDCManager` and `gormstore.NewDefaultOIDCManager`. Use
  `flow.NewKayanOIDCStrategy`, which validates CSRF state and requests a nonce.
- `LoginManager.ReloadStrategies` returns an error naming any strategy that
  failed to rebuild, rather than logging to stderr and keeping the previous
  definition live.
- `core/telemetry`, `core/logger`, and `core/config` moved to the optional
  `kayan-observability` module. Their APIs are unchanged; update the import
  path. This drops `core` from 265 transitive dependencies to 53 by removing
  the OpenTelemetry SDK, its exporters, zap, and viper from every consumer's
  build.
- `telemetry.Subscribe(dispatcher, provider)` connects OpenTelemetry metrics to
  the domain events `core/flow` already emits, so login, MFA, session, lockout,
  and rate-limit metrics work without `core` importing OpenTelemetry.
- `logger.InitLogger` returns an error instead of panicking, and `logger.Log`
  starts as a no-op logger rather than nil, so logging before configuration
  discards the line instead of crashing.
- `saml.ParseIdPMetadata` keeps every advertised signing certificate rather
  than only the first, so an IdP signing-key rollover no longer breaks logins
  at cutover.
- `scim.ApplyGroupPatch` applies PATCH to groups, including membership add,
  remove, and replace in the shapes Okta and Entra send. Group provisioning
  previously could not be served: `ApplyPatch` accepted only users.
- SAML encrypted assertions are supported through `saml.WithDecrypter` and
  `saml.NewRSADecrypter`. Key transport is RSA-OAEP and content encryption is
  AES-GCM; `rsa-1_5` and CBC modes are refused as unsafe for an endpoint that
  decrypts unauthenticated input.
- `oidc.Server.UserInfo` implements the UserInfo endpoint's logic, authorized
  by token introspection through the new `oidc.WithTokenIntrospector`.
- ID tokens carry `at_hash` and `c_hash` when `IDTokenRequest.AccessToken` or
  `Code` is set, binding the ID token to what was issued alongside it.
- SAML single logout: `ServiceProvider.InitiateLogout` builds a LogoutRequest
  redirect, `ProcessLogoutRequest` verifies an inbound one and reports whose
  session to end, and `BuildLogoutResponse` produces the reply. The signature
  on an inbound request is mandatory.
- WebAuthn attestation policy: `WebAuthnConfig.AttestationPolicy` judges a
  newly registered authenticator before the credential is stored.
  `flow.RequireTrustedAttestation` refuses `none` and `self`,
  `flow.AllowedAuthenticators` restricts by AAGUID (refusing the all-zero one),
  `flow.RequireDeviceBoundCredential` refuses a syncable passkey, and
  `flow.CombineAttestationPolicies` composes them. Nil accepts any, so
  existing deployments are unchanged.
- SAML identity-provider single logout: `IdentityProvider.ProcessLogoutRequest`
  verifies a service provider's signed LogoutRequest against that provider's
  registered certificate, `BuildLogoutResponse` answers it, and
  `BuildLogoutRequest`/`LogoutTargets` propagate an IdP-initiated logout. IdP
  metadata already advertised the endpoint; nothing served it. An unsigned or
  unverifiable request is refused.
- `IdentityProvider.RegisterSP` now takes the write lock. It wrote the
  registration map unlocked, so registering while another request looked one
  up was a concurrent map write.
- LDAP service accounts can authenticate with SASL EXTERNAL via
  `flow.LDAPConfig.ServiceAccountAuth`, taking their identity from the TLS
  client certificate instead of a stored password. A configured EXTERNAL bind
  never falls back to a simple one, and `ldapstore` refuses it when no client
  certificate is configured. `client_secret`-style mechanisms DIGEST-MD5 and
  NTLM are deliberately not offered.
- SAML `EncryptedID` is resolved in assertions and logout requests, after the
  signature has been verified. Without a decrypter it is refused with
  `ErrNoDecrypter`; a subject carrying both a `NameID` and an `EncryptedID` is
  refused with `ErrAmbiguousNameID`.
- Pushed authorization requests (RFC 9126) via `oauth2.WithPushedRequests`.
  The pushed parameters are used alone -- query parameters cannot override
  them -- a `request_uri` is single-use and bound to the client that pushed it,
  and only the URN form is accepted. `oauth2.WithRequirePushedRequests` refuses
  plain authorization requests, as FAPI 2.0 requires.
  `oidc.WithPushedRequestSupport` makes discovery advertise the endpoint only
  where it is served.
- `admin.Manager.ResolveCaller` builds a `Caller` from the user and role
  stores. Without it a role created with `CreateRole` granted nothing:
  `authorize` resolves role names against the fixed `DefaultRolePermissions`
  table, so a custom role name matched nothing and nothing bridged the two.
  A non-active account is refused, and `IsSuperAdmin` is never derived from a
  role name.
- Passkeys: `WebAuthnStrategy.BeginDiscoverableLogin` and
  `FinishDiscoverableLogin` sign a user in with no identifier, resolving the
  identity from the asserted user handle through the new
  `DiscoverableUserLoader` hook. The handle is compared against the resolved
  identity's ID -- a loader that returns anyone else is refused with
  `ErrUserHandleMismatch`. User verification is required unless overridden.
- `WebAuthnConfig.AuthenticatorSelection` and `.AttestationPreference`
  configure the registration ceremony; `flow.PasskeyAuthenticatorSelection`
  returns the discoverable-credential-with-user-verification criteria.
- `flow.LDAPConfig.FailoverAddrs` tries additional directory servers when the
  primary is unreachable. Failover happens only on a connection or search
  fault: a rejected bind is an answer, and retrying it across the estate would
  spend one failed-login count per replica. An exhausted estate reports every
  host it tried.
- `ServiceProvider.SignedMetadata` and `IdentityProvider.SignedMetadata`
  produce metadata with an enveloped XML-DSig signature and an optional
  `validUntil`. Without a signer they return `ErrNoMetadataSigner` rather than
  the unsigned document. `EntityDescriptor` now carries a stable `ID` in both
  the signed and unsigned renderings, so a signature has something to reference
  and consecutive fetches are byte-identical.
- OIDC `max_age` and `acr_values` are parsed, carried on the authorization
  code, and enforced. A code cannot be issued for a `max_age` request without
  an authentication time, `Exchange` refuses a code whose authentication has
  since gone stale, and `IssueIDToken` refuses to mint a token that would omit
  or contradict `auth_time`. ID tokens carry `acr` and `amr`;
  `DiscoveryOptions.ACRValues` advertises `acr_values_supported`.
- `oauth2.TokenResponse.Authentication` returns the nonce, `auth_time`, `acr`,
  and `amr` from the consumed authorization code. The nonce was previously
  unreachable through the ordinary flow, which left the ID-token replay defence
  implemented but unusable from outside.
- **Breaking:** `oauth2.TokenResponse` and `oauth2.AuthCode` gained fields;
  `TokenResponse` is no longer comparable with `==`, and an `AuthCodeStore`
  must persist the four new `AuthCode` fields.
- SAML step-up: `ServiceProvider.InitiateLoginWith` sends `ForceAuthn`,
  `IsPassive`, and `RequestedAuthnContext`, and the response is checked against
  what was asked. An assertion whose `AuthnContextClassRef` was not requested is
  refused with `ErrAuthnContextNotSatisfied`; one whose `AuthnInstant` predates
  a `ForceAuthn` request is refused with `ErrStaleAuthentication`.
- **Breaking:** `saml.Session` gained `ForceAuthn` and
  `RequestedAuthnContexts`, so it is no longer comparable with `==`. A
  `SessionStore` must persist both, or a step-up degrades to an ordinary login.
- SCIM sorting: `Manager.ListUsersSorted`/`ListGroupsSorted` take a
  `ListOptions` carrying `sortBy`/`sortOrder`, backed by the optional
  `SortableScimStorage`. Storage that cannot sort returns `ErrSortUnsupported`
  rather than an arbitrary order, `sortBy` resolves through the deployment's
  attribute mapping (never into the SQL directly), and a non-unique sort column
  gets the primary key as a tiebreaker so paging stays stable.
- SCIM list results are ordered by id. Paged listing used `OFFSET`/`LIMIT` with
  no `ORDER BY`, so a client paging a directory could receive some resources
  twice and never receive others, with every page looking well formed.
- SCIM responses carry a populated `meta`. Every response previously shipped an
  empty one, so a connector had no `resourceType`, no `location`, and no
  `lastModified` to sync against. `created`/`lastModified`/`version` come from
  the caller's own model through `MapperConfig.MetaMappings`, and
  `MapperConfig.ResourceBaseURL` builds `location`. Unmapped members are
  omitted rather than invented.
- SCIM conditional writes: `Manager.UpdateUserIfMatch`, `DeleteUserIfMatch`,
  `UpdateGroupIfMatch`, `DeleteGroupIfMatch`, backed by the optional
  `ConditionalScimStorage`. Storage that cannot compare and swap returns
  `ErrConditionalUnsupported` rather than falling back to a read-check-write,
  and `Manager.ServiceProviderConfig` advertises `etag` only where it works.
- The GORM OAuth 2.0 store now persists `Client.PostLogoutRedirectURIs`. It had
  no column, so the allowlist read back empty and RP-initiated logout refused
  every redirect target a deployment had registered.
- `private_key_jwt` client authentication (RFC 7523, OIDC Core section 9), via
  `oauth2.WithClientAssertions`. Assertions are single-use: a
  `ClientAssertionStore` records spent `jti` values, and without one the method
  refuses every request rather than degrading to a replayable bearer
  credential. `oauth2.WithClientKeyResolver` serves keys from a registered
  `jwks_uri`; `oauth2.Client.JWKS` holds them inline.
  `oidc.WithClientAuthMethods` makes discovery advertise the methods the
  provider can actually serve.
- `keys.ParseJWKS`, `keys.JWKS.Find`, and `keys.JWK.PublicKey` read a key set
  somebody else published -- the inverse of `keys.BuildJWKS`. An `oct` key is
  refused with `keys.ErrSymmetricJWK` rather than returned as a public key, RSA
  moduli under 2048 bits and off-curve EC points are rejected, and a kid-less
  lookup resolves only against a single-key set.
- `oauth2.ClientStore` implementations may report an unknown client as
  `(nil, nil)`. `ParseAuthorizeRequest`, `GenerateAuthCode`, and
  `ValidateClient` dereferenced the result, so such a store turned any request
  naming an unregistered `client_id` into a panic in the caller's handler.
- `flow.ErrLDAPAmbiguousUser` refuses a login whose username matched more than
  one directory entry. The strategy took `entries[0]`, so a duplicate `uid`
  anywhere under the base DN meant the password was checked against whichever
  DN the server listed first. LDAP enforces no uniqueness by default.
- `flow.LDAPSearchRequest.SizeLimit` and `flow.ErrLDAPResultTruncated` report a
  search the directory cut short instead of returning a shortened result that
  reads as complete. Active Directory truncates at `MaxPageSize` (1000).
- `flow.ErrLDAPSearchFailed` distinguishes a directory search that failed from
  one that matched nobody. They were collapsed, so an outage, a mistyped base
  DN, or a size-limit refusal all reported as `ErrLDAPUserNotFound`. LDAP
  failures now wrap their cause.
- `ldapstore.WithStartTLS` connects on the plaintext port and upgrades before
  any bind. Directories that publish 389 with StartTLS and never publish 636
  were previously unreachable, with no workaround inside the library.
- `kayan-oidc-provider/gormstore` persists the authorization code's `Nonce`.
  It was silently dropped, so every deployment on this adapter issued ID
  tokens with no nonce claim and lost the binding between a sign-in and the
  token it produced. Existing deployments pick up the column on the next
  `AutoMigrate`; codes issued before the upgrade carry no nonce.
- `oidc.Server.ParseEndSessionRequest` implements RP-initiated logout, which
  discovery already advertised with nothing behind it. `oauth2.Client` gains
  `PostLogoutRedirectURIs`, and `oidc.WithClientStore` supplies the store the
  allowlist is read from. `BuildDiscovery` now refuses to advertise an
  end-session endpoint when no client store is configured.
- `saml.ServiceProvider.ProcessRedirectLogoutRequest` verifies a LogoutRequest
  that arrived over the HTTP-Redirect binding, which the metadata document
  already advertised but no code path could check. `saml.VerifyRedirectSignature`
  is exported for callers verifying other redirect-bound messages.
- Outgoing SAML `AuthnRequest` messages are signed when `Config.SignRequests`
  is set, through the new `saml.RedirectSigner` seam and
  `saml.WithRedirectSigner`. Previously the flag was read only to populate
  metadata, so a service provider advertised signed requests and sent unsigned
  ones; it now fails closed when it cannot sign. `Config.SignatureMethod` is
  honoured, and RSA-SHA1 is refused rather than silently upgraded.
- SAML metadata generation emits `KeyDescriptor` elements, logout endpoints,
  NameID formats, and `WantAssertionsSigned`. The previous documents carried
  no key material, so an identity provider had nothing to verify signatures
  against or encrypt to. `saml.Config` gains `NameIDFormat` and
  `EncryptionCertificate`.

See [the pre-1.0 migration notes](docs/reference/pre-1.0-migration.md) for the
upgrade path. These changes are not published as a stable 1.0 release yet.

### Added
- **Authentication Strategies**
  - Password strategy with bcrypt hashing
  - OIDC strategy for social login (Google, GitHub, etc.)
  - WebAuthn/Passkeys strategy for passwordless auth
  - SAML 2.0 SP/IdP support for enterprise SSO
  - Magic Link strategy for email-based login
  - TOTP strategy for multi-factor authentication

- **Session Management**
  - Database-backed sessions with revocation
  - JWT stateless sessions
  - Session rotation with refresh tokens
  - Logout notification hooks

- **Authorization**
  - RBAC (Role-Based Access Control) engine
  - ABAC (Attribute-Based Access Control) engine
  - Hybrid policy combining RBAC + ABAC

- **Multi-Tenancy**
  - Full tenant isolation
  - Multiple resolution strategies (header, domain, path)
  - Tenant lifecycle hooks

- **Security**
  - Rate limiting with Redis backend
  - Account lockout protection
  - Audit logging (SOC 2/ISO 27001 aligned)
  - Compliance utilities (data retention, encryption)

- **Consent Management**
  - GDPR/CCPA aligned consent tracking
  - Consent history and versioning
  - Export capabilities

- **Observability**
  - OpenTelemetry tracing
  - Prometheus metrics
  - Structured logging with zap

- **Developer Experience**
  - BYOS (Bring Your Own Schema) architecture
  - Hook system for registration/login flows
  - Comprehensive examples directory
  - OpenAPI specification

The items below are historical aspirations, not claims about a released or
supported version. The authoritative current status is in
[docs/reference/capabilities.md](./docs/reference/capabilities.md).

---

## Release Categories

- **Added** - New features
- **Changed** - Changes in existing functionality
- **Deprecated** - Features to be removed in future
- **Removed** - Removed features
- **Fixed** - Bug fixes
- **Security** - Vulnerability fixes
