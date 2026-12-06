# NEXUS architecture (current foundation)

## Components

- **Next.js App Router** provides the public editorial pages and a separate `/app` console. Agents, approvals, wallets, and audit pages read actual API records; empty and unavailable states are explicit.
- **FastAPI** serves the OpenAPI REST interface, Pydantic request validation, and policy decisions through OPA when configured.
- **SQLAlchemy 2 and Alembic** persist and migrate organization-scoped records. PostgreSQL enables and forces row-level security on agent, capability, approval, wallet, ledger, memory, nonce, and audit tables. The API runs as a restricted non-owner role; transaction-local organization context is re-established after commits. For a quick local Python run, SQLite schema creation remains enabled.
- **Authentication** hashes passwords with Argon2id, issues opaque eight-hour HttpOnly session cookies, stores only session-token hashes, enforces CSRF tokens, and resolves tenant scope through a verified organization membership. Roles gate agent management, wallet creation, approvals, and membership changes.
- **Ed25519** creates a signing key pair on agent registration. The private key is returned once in the response and never persisted by the API. Authorized operators can rotate an active agent key; the old key is replaced, capability chains involving that agent are revoked, and the new private key is returned once.
- **Authorization gateway** verifies signed agent requests, five-minute timestamps, one-use nonces, signed capability chains, resource/action/audience/amount limits, and OPA policy decisions when configured. Root capabilities use an operator-managed signing secret; agents sign attenuated child capabilities. Revocation propagates to descendants.
- **Simulated ledger** stores integer minor units and an idempotency key. It is not connected to payment rails.
- **Audit journal** links events with SHA-256 hashes and serializes PostgreSQL appenders with a transaction-scoped advisory lock. It does not anchor a signed checkpoint externally; SQLite does not serialize appends.
- **Task queue** stores tenant-scoped work requests and supports creator/admin cancellation while queued. Execution history is modeled and readable, but no worker consumes tasks and task instructions are never run by the API.
- **Redis** provides atomic one-use agent nonce storage with a ten-minute TTL and can provide account rate limiting. The API currently applies a ten-attempt, 15-minute login limit using Redis or an in-process SQLite-development fallback. If Redis is unavailable when configured, API startup fails closed.
- **OPA** evaluates the Rego policy in `backend/opa/nexus.rego` for policy previews and gateway operations. When configured, OPA failures return an unavailable error and do not fall back to the local policy function.
- **Organization policy studio** stores tenant-scoped, structured deny rules. Drafts are inactive until explicitly enabled. Enabled rules only restrict baseline OPA/local decisions; they cannot grant access or bypass capability and approval checks. Rule edits require deactivation and changes are audited.
- **Notifications** are persisted per user and linked to hash-chained audit event IDs. The authenticated WebSocket streams the latest 50 user-scoped events and polls for new records; clients reconnect and refresh the REST inbox. Approval expiry is enforced in the gateway and a bounded background sweep marks up to 500 expired requests per organization each cycle.

## Implemented vertical slice

Agent registration → scoped signed capability → signed, nonced gateway request → deterministic policy decision → optional human approval record → simulated wallet operation → organization-scoped audit listing and hash-chain verification. A separate task slice persists scoped work requests, cancellation, and execution-history records without running code; each task detail reconstructs related task audit events. Gateway reads are limited to the agent's own profile and organization wallet listings/details; unknown reads and all unsupported writes fail closed. Memory records are scoped to one agent and organization. Agent revocation disables agent use, credential rotation invalidates the old signing key and associated capabilities, and capability revocation disables descendants. Organization Owners can rename their organization; no cross-organization creation or billing controls exist.

## Trust boundaries and important limits

Authentication and membership bind human API requests to an organization, with role checks on sensitive actions. This is not a production identity system: exhaustive PostgreSQL object-level authorization tests are missing. Redis and OPA have not been exercised against live services here. The shared server root-capability key is derived from `NEXUS_CAPABILITY_SIGNING_SECRET`; losing or rotating it invalidates root capabilities. The simulated ledger is not connected to payment rails. Run only on a local trusted machine. Never connect real funds, production agents, or untrusted clients.

## Planned production evolution

Run the PostgreSQL RLS migration and adversarial tenant suite; sign remote audit checkpoints; add an isolated task worker only after its enforcement can be independently tested. MCP Streamable HTTP now exposes only the signed gateway operation and inherits the existing authorization path.
