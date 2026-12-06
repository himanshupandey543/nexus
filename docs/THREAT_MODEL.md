# NEXUS threat model — prototype

This is a scope note, not a security certification. It follows the asset / trust-boundary style of OWASP ASVS and API Security Top 10 reviews.

## Assets

- Agent public identities and one-time private key response.
- Organization-scoped agent records, approvals, simulated balances, memory, and audit records.
- Approval decisions and policy outcomes.

## Threat actors and attack surfaces

- An unauthenticated caller who attempts account abuse, a signed-in user who attempts cross-organization access or an operation outside their role, or a caller who reuses idempotency keys or bypasses the UI.
- A compromised agent that attempts actions outside its intended scope.
- A local user with direct database access who edits stored records.
- Browser-originated requests to the API.

## Implemented controls

- Pydantic bounds and enums/patterns on request fields.
- Argon2id password hashing, opaque server-side sessions with hashed tokens, an eight-hour expiry, HttpOnly/SameSite session cookies, and CSRF token checks.
- Organization scope is resolved from a live session and membership record; roles gate sensitive API actions.
- Approval decisions are restricted to Owner, Administrator, or Security Analyst roles and include the acting user in the audit payload.
- Ed25519 public identity generation with private-key persistence omitted.
- Authorized Ed25519 key rotation replaces the active agent public key, revokes associated capability chains, audits the key fingerprint, and returns the replacement private key once.
- Agent actions use canonical Ed25519-signed requests, a five-minute timestamp window, and organization/agent-bound atomic Redis nonces or SQL uniqueness in SQLite fallback mode.
- PostgreSQL migrations enable and force RLS on organization-owned domain tables, using a transaction-local tenant setting. The web process uses a dedicated non-owner database role; migration operations use the separate owner connection.
- Login attempts are limited per account. Password reset uses a one-time 30-minute token stored as a hash, does not disclose account existence, and revokes active sessions. SMTP delivery is configurable.
- When configured, policy previews and agent gateway decisions use the bundled OPA Rego rules; transport or response failures fail closed.
- Capabilities bind action, resource scopes, audience, expiry, and optional amount ceilings. Agent-signed delegation must be a subset of its parent; revoking a capability revokes its descendants. The gateway denies unsupported resource/action combinations.
- Transfers additionally require an exact approved operation and are recorded in the simulated ledger with an idempotency key.
- Policy evaluation denies revoked agents and actions outside a small allowlist; sensitive decisions require an approval matching agent, operation, and resource.
- Agent lookups and primary record queries include organization scope.
- Wallet amounts are integer minor units, nonnegative balances are checked, and transfer idempotency keys are unique.
- Audit event hashes include the previous event hash and canonicalized payload.
- Compose database and API ports bind to loopback for local development.
- Task records are organization-scoped, cancellation is limited to the creator or an organization administrator, and task instructions are not executed by the API service.

## Residual risks / release blockers

- **Account abuse:** login is limited to ten attempts per normalized account per 15-minute window. Password resets use single-use 30-minute tokens, return an account-enumeration-safe response, and revoke sessions. SMTP delivery must be configured. MFA and registration abuse monitoring are absent.
- **Tenant isolation:** PostgreSQL RLS policies and separate runtime/migration roles are implemented in migrations and Compose, but PostgreSQL execution and a comprehensive adversarial object-level authorization suite have not been verified in this environment.
- **Gateway operations:** the gateway implements agent profile reads, organization wallet listing/inspection, and simulated wallet transfer. Other writes and external integrations are not implemented and fail closed.
- **Policy administration:** authorized operators can create inactive tenant-scoped deny rules, test them, and activate/deactivate them. Active rules are a restrictive layer applied after the baseline engine; arbitrary Rego editing, allow rules, policy bundles, and signed policies are not implemented.
- **Approvals and notifications:** requests expire after 30 minutes; gateway transfer checks reject expired approvals, and a bounded background worker marks pending requests expired. Notifications are copied to each organization member and filtered again by user identity on read and on WebSocket delivery. The WebSocket has a per-process polling design; distributed fanout and connection quotas are not implemented.
- **Nonce operations:** Redis nonce storage is atomic with a ten-minute TTL when configured; the SQLite fallback cleans old rows. Redis and PostgreSQL runtime behavior have not been exercised in this environment.
- **Capability root key:** root capabilities rely on a stable operator-managed `NEXUS_CAPABILITY_SIGNING_SECRET`. Rotation invalidates existing roots. No key rotation ceremony or HSM integration exists.
- **Audit integrity:** PostgreSQL appenders use an advisory lock, while SQLite concurrent writes are not serialized. Database administrators can rewrite the chain, and no signed external checkpoint exists.
- **Key handling:** registration and rotation return unencrypted private keys over the local development HTTP interface. The caller must secure them. No key escrow or recovery exists, and rotation must be performed from a trusted, protected operator session.
- **Sandbox/external integrations:** task records can be queued, but no isolated worker or external tool integration is implemented. MCP Streamable HTTP exposes only the signed policy gateway tool and routes requests through the existing authorization flow; local Host/Origin defaults are loopback-only, while production allowlists require operator configuration. OPA is configured in Compose but has not run in this environment.
- **Web controls:** the frontend adds a per-request nonce CSP, frame/content-type/referrer/permissions headers, and the API adds defensive response headers. The style-attribute directive permits inline styles for current UI components. Production CORS origins must be configured per deployment; SMTP delivery verification and JavaScript dependency advisory scanning remain incomplete. The Python dependency audit reported no known vulnerabilities in the resolved set at the time of the check.

Do not expose this prototype to untrusted networks or use it for production agent authority or money movement. A tenant-isolation/security release gate must wait for PostgreSQL RLS and an authenticated adversarial object-level authorization suite.
