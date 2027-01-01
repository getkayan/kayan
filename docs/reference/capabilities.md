# Capability and Stability Matrix

Kayan is pre-1.0. This page is the source of truth for what the project supports
today and what must be proven before an API is declared stable.

Kayan is a headless library. It requires no database, ORM, cache, HTTP framework,
UI, or server runtime. `kayan-gorm` and `kayan-redis` are optional reference
adapters; applications may implement the consumer-defined interfaces instead.

Package-level freeze status and remaining evidence gates are tracked in the
[API stability map](api-stability.md).

## Current capabilities

| Area | Status | Notes |
|---|---|---|
| Identity contracts and BYOS | Release candidate | Arbitrary models and ID types through `FlowIdentity`, `any`, and factories |
| Password, OTP, TOTP, magic link, API key, recovery | Release candidate | Transient credentials have an atomic single-use storage contract; OTP codes are bound to the account they were issued to and `PasswordAuth` installs lockout by default; external review remains required |
| WebAuthn and social/OIDC login | Experimental | Security-sensitive multi-step flows are still being hardened |
| JWT and database sessions | Release candidate | Revocation is keyed on the session id, so logout also ends the refresh token, and `Delete` errors rather than reporting a logout it cannot perform; SSO has transport-neutral contracts plus optional GORM and Redis adapters; multi-node operation remains experimental |
| [Delegated access](../concepts/sessions.md#delegated-access) | Experimental | Short-lived, single-audience credentials for standing grants. Applications supply the grant store and authorize both identities at dispatch. OAuth token exchange is outside this API. |
| RBAC, ABAC, hybrid policy | Release candidate | ReBAC object enumeration remains incomplete |
| OAuth 2.0 and OIDC provider | Experimental | Authorization code uses PKCE; UserInfo, RP-initiated logout, and the `at_hash`/`c_hash` bindings are implemented; access tokens are signed and introspected through the key provider, so rotation applies to them; protocol audit persistence has an explicit failure callback; formal certification remains pending |
| SAML 2.0 | Experimental | Encrypted assertions are supported with RSA-OAEP key transport and AES-GCM content encryption; rsa-1_5 and CBC modes are refused. Single logout covers SP-initiated requests and verified inbound ones. Metadata generation emits key descriptors, endpoints, and NameID formats. Metadata retrieval is injectable, bounded, and public-HTTPS-only by default; interoperability evidence remains pending |
| SCIM 2.0 | Experimental | Discovery, value-path parsing, and filtered PATCH sub-attributes are implemented, including group-membership PATCH in the shapes Okta and Entra send; storage adapters may explicitly reject multi-valued shapes they cannot represent |
| GORM and Redis adapters | Experimental, optional | GORM passes the shared storage suite; CI exercises concurrent atomicity on real PostgreSQL/MySQL and SSO lifecycle/concurrency on real Redis |
| Tenant resource governance | Experimental | Per-tenant and global rate/concurrency admission is available in memory and Redis; CPU, memory, database, and queue isolation remains host-owned |
| CLI | Experimental | Its remote administration API is not part of the stable library contract |

## Observability

Kayan emits domain events through `core/events`, which `core/flow` already
dispatches for login, registration, MFA challenges, session lifecycle, lockout,
and rate limiting. That is the instrumentation seam: subscribe to it and route
events wherever the deployment already sends telemetry.

The optional `kayan-observability` module provides an OpenTelemetry
implementation. `telemetry.Subscribe(dispatcher, provider)` connects a provider
to those events, giving login, MFA, session, and throttling metrics without
`core` importing OpenTelemetry -- the whole SDK stays out of the build for
deployments that do not ask for it.

Kayan writes nothing to stdout or stderr. A headless library cannot know where
a host wants its logs, and a log line the caller cannot intercept is not
observability.

## Multi-tenancy

Tenant isolation in `kayan-gorm` covers identities, credentials, sessions,
auth tokens, audit events, devices, MFA enrolments, roles, SSO sessions, and
ReBAC tuples. It is applied by GORM callbacks, and every database must declare
its tenancy with `gormstore.RegisterTenantIsolation(db)` or
`RegisterSingleTenant(db)`; until it does, statements on tenant-scoped tables
fail with `ErrTenantIsolationNotRegistered` rather than run unscoped. Upserts
cannot take over another tenant's row on any dialect, and query shapes the
callbacks cannot scope (raw SQL, string joins, subqueries) are refused.
PostgreSQL row-level security can enforce the same boundary inside the
database (`EnableRowLevelSecurity`).

The OAuth/OIDC and SCIM GORM stores, the Redis SSO and session stores, and the
lockout and rate-limit keys in `core/flow` are scoped by the tenant in the
context as well.

One boundary is inherent to BYOS. `GetIdentity` and `FindIdentity` query the
caller's own identity struct, so a multi-tenant deployment must implement
`tenant.Scoped` on it; one that does not is refused with `ErrUnscopedModel`
rather than read across tenants. SCIM users likewise need
`scim.MapperConfig.TenantField`.

Data isolation does not prevent a noisy tenant from exhausting shared runtime
capacity. `tenant.Governor` adds per-tenant and global rate/concurrency budgets;
`RedisConcurrencyLimiter` shares expiring leases across replicas. See
[Tenant Resource Governance](../concepts/resource-governance.md). CPU, memory,
database-pool, and worker-queue scheduling remain infrastructure concerns.

SAML step-up authentication is available through
`ServiceProvider.InitiateLoginWith`. `RequestedAuthnContext` is enforced by
exact membership in the list the request sent, not by the `Comparison`
semantics: ranking an identity provider's proprietary class references is
knowledge only the deployment has, and a library that guessed at the ordering
would let assertions through that the deployment considers weaker. List every
acceptable reference.

## Planned for 1.x

The first stable release does not include these. They are planned as additive
1.x features, in this order, each landing with conformance or interoperability
evidence rather than as an unproven surface:

1. OAuth 2.0 device authorization grant (RFC 8628) -- implemented, experimental;
   conformance evidence pending
2. Token exchange (RFC 8693)
3. Dynamic client registration (RFC 7591 / 7592)
4. DPoP (RFC 9449)
5. SCIM bulk operations
6. Request objects passed by value (RFC 9101)

Until a feature lands it is refused, not ignored: a `request` parameter is
answered with `request_not_supported`, and discovery does not advertise any of
them. Request objects passed by reference (`request_uri` as a URL) are not
planned; see below.

Pushed authorization requests are implemented. `request_uri` accepts only the
`urn:ietf:params:oauth:request_uri:` form; a URL there is the RFC 9101
fetch-the-request-object feature, and resolving one would make the
authorization endpoint retrieve attacker-chosen addresses.
Unsupported capabilities must not be advertised by discovery metadata.

`private_key_jwt` is implemented. `client_secret_jwt` is not, and will not be:
signing an assertion with the client secret requires the provider to hold that
secret in a recoverable form, and Kayan stores only a one-way hash.
Discovery derives `token_endpoint_auth_methods_supported` from the provider's
configuration through `oidc.WithClientAuthMethods`, so a deployment without a
`ClientAssertionStore` does not advertise a method it would refuse.

## The 1.0 gate

A capability becomes stable only after its public contract is frozen, unit and
race tests pass, relevant integration and conformance suites pass, documentation
examples compile, and critical or high findings from the independent security
review are resolved. Compliance helpers are not claims of SOC 2, ISO 27001,
GDPR, or CCPA certification.
