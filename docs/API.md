# API reference

The interactive OpenAPI document is served at `/docs`. Registration and login use a CSRF preflight at `/api/auth/csrf`; successful authentication sets HttpOnly session and readable CSRF cookies. Use credentials-included requests and `X-CSRF-Token` on unsafe human requests. The server resolves organization scope from the session membership; clients cannot select a tenant with a header.

Password recovery is account-enumeration-safe. Configure `SMTP_HOST`, `SMTP_PORT`, optional SMTP credentials, and `SMTP_FROM` to send reset links. Tokens are stored as hashes, expire after 30 minutes, work once, and resetting a password revokes all current sessions. In development without SMTP, the request returns the same generic response but does not send or create a reset token.

Agent calls to `POST /api/gateway/execute` do not use browser cookies. The caller signs the canonical UTF-8 JSON payload containing `organization_id`, `agent_id`, `action`, `resource`, `amount_minor`, `approval_id`, `capability_id`, `request_id`, `nonce`, and Unix `timestamp` (sorted keys, compact separators). The signature is base64url Ed25519. Timestamps must be within five minutes and nonces are single-use. The capability must be active, unexpired, scoped to the action/resource/audience and amount, and have a valid signature chain. Root capabilities are signed by the configured server key; delegated capabilities are signed by their issuer agent and must attenuate the parent scope. Transfer requires a separate approved record matching the agent, wallet, action, and exact amount.

| Method | Route | Purpose |
|---|---|---|
| GET | `/health` | Process health |
| GET | `/health/ready` | Database, Redis, and configured OPA readiness |
| GET | `/api/auth/csrf` | Issue the pre-authentication CSRF token |
| POST | `/api/auth/register` | Create account, organization, Owner membership, and session |
| POST | `/api/auth/login` | Authenticate and issue a session |
| POST | `/api/auth/password-reset/request` | Send an expiring one-time reset link when the account exists |
| POST | `/api/auth/password-reset/confirm` | Set a new password and revoke all existing sessions |
| GET | `/api/auth/me` | Read current user, organization, and role |
| POST | `/api/auth/logout` | Revoke the current session |
| GET, POST | `/api/members` | List members or add an existing account to the organization |
| PATCH, DELETE | `/api/members/{id}` | Change a member role or remove membership |
| PATCH | `/api/organization` | Rename the current organization (Owner only) |
| GET, POST | `/api/agents` | List or register an Ed25519 agent identity |
| GET | `/api/agents/{id}` | Read an organization-scoped agent record and capability counts |
| POST | `/api/agents/{id}/rotate-credentials` | Rotate an active agent key, revoke its capability chains, and return the replacement private key once |
| POST | `/api/agents/{id}/revoke` | Revoke an agent |
| POST | `/api/tasks` | Queue an organization-scoped task record; does not execute it |
| GET | `/api/tasks` | List the latest 200 organization tasks |
| GET | `/api/tasks/{id}` | Read one task within the current organization |
| GET | `/api/tasks/{id}/timeline` | Reconstruct related audit events and execution records for a task |
| POST | `/api/tasks/{id}/cancel` | Cancel a task that remains queued |
| GET | `/api/executions` | List recorded worker executions (empty until a worker is configured) |
| GET | `/api/executions/{id}` | Read a recorded execution and bounded output logs |
| GET, POST | `/api/capabilities` | List capabilities or issue an operator-signed root capability / agent-signed delegated capability |
| POST | `/api/capabilities/{id}/revoke` | Revoke a capability and all descendants |
| POST | `/api/gateway/execute` | Validate a signed agent action, nonce, capability chain, and policy |
| POST | `/api/policy/evaluate` | Evaluate an action (`ALLOW`, `DENY`, `REQUIRE_APPROVAL`) |
| GET, POST | `/api/policies` | List organization policies or create an inactive deny-rule draft |
| GET, PATCH | `/api/policies/{id}` | Read a policy or edit its rule / activation state |
| POST | `/api/policies/{id}/test` | Simulate a request against the baseline and active organization policies |
| GET | `/api/security/checks` | Run non-destructive policy-engine probes |
| GET, POST | `/api/approvals` | List or request human review |
| POST | `/api/approvals/{id}/decision` | Record `approved` or `rejected` |
| GET | `/api/notifications` | List the signed-in user's organization notifications and unread count |
| POST | `/api/notifications/{id}/read` | Mark one user-scoped notification as read |
| WebSocket | `/api/notifications/stream` | Receive persisted, user-scoped notification events; session and Origin are checked |
| GET, POST | `/api/wallets` | List or create simulated wallets |
| GET | `/api/transactions` | List the latest 250 simulated ledger entries |
| POST | `/api/wallets/{id}/transfers` | Human-session initiated signed-agent transfer with a capability, exact approval, and idempotency key |
| GET, POST | `/api/agents/{id}/memory` | Read or create owner-scoped memory |
| GET | `/api/audit` | List the latest 100 audit events |
| GET | `/api/audit/verify` | Verify the currently stored local hash chain |
| GET | `/api/audit/{id}` | Read one organization-scoped audit event |

The MCP Streamable HTTP endpoint is `/mcp/`. It exposes `nexus_gateway_execute`, which accepts the same signed agent-action fields as `/api/gateway/execute` and passes them through the same signature, nonce, capability, approval, policy, ledger, and audit checks. MCP transport does not create authority of its own and does not run queued task instructions. Local defaults restrict MCP Host and Origin values to loopback. Production must set explicit comma-separated `NEXUS_MCP_ALLOWED_HOSTS` and `NEXUS_MCP_ALLOWED_ORIGINS` values. Configure these to the exact proxy-facing host and browser origins; do not use wildcard hostnames.

Approval requests expire after 30 minutes. A background sweep marks pending requests expired, and the gateway rejects approvals after their expiry timestamp even if they were previously approved. Organization policies are structured restrictive deny rules; the studio does not edit arbitrary Rego or create allow rules. Audit events for agent, policy, approval, transfer, and failure changes create notifications for organization members. The WebSocket stream checks the user session and membership on each poll, and the API inbox only returns records addressed to that user.

The gateway currently exposes read-only agent inspection, wallet listing and inspection, and simulated wallet transfer. Other writes and external systems are not connected and fail closed. Tasks are persisted and auditable but remain queued because no isolated execution worker is configured; the API does not execute task instructions. If `REDIS_URL` is configured, atomic `SET NX` nonce records expire after ten minutes; without Redis, SQLite fallback records are cleaned after ten minutes. PostgreSQL and live Redis behavior have not yet been exercised in this environment. Password reset mail requires SMTP configuration; reset responses do not reveal whether an account exists. Use the service locally for development only.
