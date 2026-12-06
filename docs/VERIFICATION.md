# Verification record

Checked 2026-12-06 in the local workspace.

## Passed

- `npm run typecheck` — passed after adding the agent detail and credential rotation views.
- `npm run build` — passed; Next.js generated the application and public routes, including dynamic agent detail and credential routes.
- `npm install` after the PostCSS override — completed and reported 0 known vulnerabilities in the resolved frontend tree.
- Backend pytest workflow suite — 28 passed, 1 skipped. The PostgreSQL RLS integration test is skipped unless a migrated `nexus_app` URL is supplied. Coverage includes account sessions and roles, login throttling, single-use password reset/session revocation, API security headers, signed gateway reads and tampering/replay/tenant mismatch, capability delegation attenuation and revocation, credential rotation, task tenant isolation/cancellation and task timeline isolation, MCP tool registration and routing through the signed gateway, restrictive policy activation and gateway enforcement, user-scoped audit notifications, authenticated notification WebSocket delivery and read state, expired approval rejection, Owner-only organization rename, fake-Redis atomic nonce behavior, OPA request/fail-closed behavior, active adversarial policy probes, transfer approval/idempotency, memory ownership, and audit-chain verification.
- `ruff check app tests alembic` and `ruff format --check app tests alembic` — passed.
- `pip-audit -r backend/requirements.txt` — no known vulnerabilities reported for the resolved Python dependencies at the time of this check.
- Live local HTTP smoke against SQLite — passed registration, Owner session role, unsafe-request CSRF denial, wallet and agent creation, generic password-reset response, second-organization registration, and cross-tenant agent isolation.
- Agent credential-rotation HTTP smoke — passed organization-scoped authentication, one-time private key response, updated public identity, and revocation of an existing capability.
- Task HTTP smoke — passed task creation (202 queued), detail read, cancellation, and an empty execution-history response while no worker is configured.
- MCP Streamable HTTP smoke — passed localhost client initialization, discovery of `nexus_gateway_execute`, and a rejected call reported as an MCP tool error for a nonexistent agent. An in-process MCP client also executed a valid signed agent read through the shared gateway successfully.
- Notification flow — passed authenticated registration and agent creation, user-scoped unread inbox read, WebSocket delivery with Origin/session checks, and mark-read behavior.
- Approval expiry — passed migrated schema checks, expired pending inbox transition, and expired approved-transfer rejection.
- Organization policy controls — passed restrictive rule create/edit/activation, other-tenant 404, policy-denied signed gateway operation, and allowed result after rule deactivation.
- Task flight recorder — passed task creation/cancellation event reconstruction and organization-scoped not-found behavior.
- Organization management — passed Owner rename and denied a Developer role.
- API readiness endpoint — returned `ready` while the local service was running.
- `docker compose config --quiet` with an ephemeral validation-only signing secret — passed. This validates configuration parsing only; it does not start the services.
- Direct-navigation HTTP check against the production build — 18 public/application routes returned 200, and an unknown route returned the custom 404 status.
- Direct-navigation check for the new task, execution, settings, report, and audit-detail routes — 10 routes returned 200; CSP nonce and frame headers were present.
- Final direct-navigation check — 8 agent registration/permissions, delegation graph, policy, task, and organization settings URLs returned 200. The route CSP allowed the configured local WebSocket, denied `unsafe-inline` scripts, and retained `X-Frame-Options: DENY`.
- Per-request CSP check against the production build — the response nonce matched the rendered Next.js script nonce, script execution did not allow `unsafe-inline`, and frame protection was present.
- `docker compose config --quiet` — passed with an ephemeral validation-only signing secret; it validates parsing and does not start services.
- Python AST parsing — passed for all backend Python files, including the MCP gateway and migration scripts.
- Alembic revisions `0001_initial_schema` through `0006_approval_expiry` upgraded a clean local SQLite database to `0006_approval_expiry (head)`, and `alembic check` found no schema differences. This checks the frozen initial schema and SQLite migration path; it does not exercise PostgreSQL RLS behavior.

## Not verified

- PostgreSQL RLS and runtime-role grants, Redis, and OPA have not been run against live services. Docker's client is present but its engine is unavailable. The downloaded OPA executable could not run under this Windows environment, so Rego compilation was not verified.
- The PostgreSQL row-isolation integration test is written but not run. Isolated task execution, multi-instance WebSocket fanout/load behavior, full browser journey/accessibility checks, deployment, and production health checks remain incomplete. MCP production Host/Origin allowlists are operator-configured and were not tested behind a deployment proxy.
- Execution history stays empty until an isolated worker is deployed. Profile editing and API-key management are not implemented; those settings pages explain the current limitation.
- Live HTTP verification used SQLite, not PostgreSQL, and did not exercise the real SMTP, Redis, or OPA services. It is a small smoke check, not the full end-to-end journey.
- Python 3.13 test execution required SQLAlchemy's pure-Python fallback because Windows application control blocked its native extensions. The suite passed in that configuration; this does not replace testing in the deployment image.
- `npm audit --omit=dev` could not contact the npm advisory registry because DNS resolution for `registry.npmjs.org` failed. The earlier `npm install` report is not a substitute for a current JavaScript advisory scan.
- Final reruns in this shell were constrained by the local environment: `python.exe` resolved to a Windows Store shim that could not launch, and `next build` could not create a generated route directory under the existing `frontend/.next` ACL (`EPERM`). The backend suite and optimized build passed in the earlier verification run above; TypeScript typecheck passed again in this final run.

The local pytest suite exercises persisted workflow functions against SQLite and auth/session dependencies directly; the Redis and OPA tests use fakes, and the PostgreSQL RLS configuration is not a certification. The SQLite migration chain has been applied, but live PostgreSQL behavior, SMTP delivery, OPA Rego compilation, and the Compose services have not been exercised end to end. See [THREAT_MODEL.md](THREAT_MODEL.md) for release blockers.
