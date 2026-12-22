# Changelog - Identity Core API

## [Unreleased]

### 2026-12-22 - What an answer of the biometric-processor costs, and who it may lock out

- **A spoofed face costs a strike.** The processor refuses a photo with HTTP 400
  `LIVENESS_FAILED` or 403 `ANTISPOOF_BLOCKED`. The adapter passes the processor's
  `error_code` on, every 4xx verdict keeps the strike, and the audit reason is `face_spoof_detected` (MFA step, `FaceAuthHandler`, `/auth/2fa/verify-method`).
- **An outage costs nothing, for every method.** `BiometricVerdict` is the single reading of an
  answer. Breaker open, lane full, timeout, transport error, 5xx, 408 and 429 are `NOT_JUDGED`:
  the reservation is given back (FACE, VOICE and PUZZLE alike), the step answers a retryable
  `VERIFIER_UNAVAILABLE`, `/auth/2fa/verify-method` answers 503 with the same code, and the
  audit reason is `verifier_unavailable`. Before, an outage locked VOICE and PUZZLE users.
- **Login has its own breaker.** `BiometricServiceAdapter` has four lanes (`ProcessorLane`: login, interactive,
  enrollment, status), each with its own breaker and bulkhead; the settings under
  `biometric.service.resilience` apply to each lane. An empty picture is refused here
  (`EMPTY_IMAGE`) and never sent, and an HTTP 500 that carries the processor's own error report
  is about one request and does not count towards the breaker. `BiometricProcessorClient`
  (document scan, video interview) has timeouts only: no breaker and no bulkhead.
- `/api/v1/biometric/**` and `/auth/2fa/verify-method` are rate limited per signed-in user
  (20 a minute; training puzzles use the general API budget; `/biometric/health` is free).
- **`/auth/login` counts parallel guesses.** The password attempt is reserved before the
  comparison, in the same transaction, so guesses sent at the same moment share the five
  attempts.
- **NFC chip check.** The adapter called `/api/v1/api/v1/nfc/verify-authenticity`, which the
  processor does not have, so the check always failed. The path is now relative to the base URL
  like every other call, and the default `BIOMETRIC_SERVICE_URL` of the docker and prod profiles
  ends in `/api/v1` like the deployed value.
- Client-computed embeddings must have the right length and finite values between -1000 and 1000
  (`EmbeddingFormat`), at the MFA step (HTTP 400, no attempt used) and at enrollment.
- A training puzzle (`verifyPuzzleChallenge`) soft-passes with `VALIDATION_UNAVAILABLE` when the
  breaker is open, as it already did when the processor was down.
- Revoking a FACE or VOICE enrollment checks whether the processor deleted the template. If not,
  the log says so and the deletion goes to the biometric deletion outbox, which repeats it; an
  order waits while the user has enrolled the same method again.
- A challenge that could not be delivered is audited as `challenge_not_delivered_*`, no longer as
  `valid_code_not_applied_*`.
- `BiometricProcessorContractTest` drives every method of the real adapter against a loopback
  server and compares what was sent with the OpenAPI snapshot. It used to compare a list in the
  test with the snapshot and could not see a wrong path.

### 2026-12-21 - MFA step attempt reservation and settlement (security review, #285)

- Every MFA step attempt is reserved atomically in the first transaction, under the
  session row lock and before any remote call (`login_factor_attempts.reserveAttempt`),
  so parallel wrong tries cannot share one attempt and a crash or timeout never gives a
  free guess. Local factors reserve the same way.
- The reservation is given back on a proven success, on a non-verdict challenge, on an
  outage of the biometric-processor (nothing was judged, see the entry above), and when a
  consumed valid code cannot be applied (session moved on, replaced by another
  user's/tenant's session, expired, cancelled, or the second transaction failed). Those
  discarded valid-code cases keep no strike, write an audit row and answer a clear
  retryable error (409 `STEP_ALREADY_PROCESSED` / `STEP_NOT_APPLIED`).
- The second transaction re-checks that the locked session is the same session and
  owner the gates ran for, in addition to the step/progress check.
- An audit write failing after commit (step completed / MFA complete) is logged loudly
  and no longer turns a finished step into an error. `beginIdentifierLogin` re-runs the
  account and tenant gates on the fresh user row before opening the MFA session.
- SMS_OTP remote verification marks the phone verified only after the verified step is
  applied and committed.
- Malformed step payloads (wrong JSON type for a field, e.g. a numeric OTP code) are
  rejected with HTTP 400 before any attempt is reserved, in every method. A handler
  exception that judged no guess gives the reservation back; a timeout or transport
  exception thrown by a handler (the SMS provider) keeps it, an outage of the
  biometric-processor does not (see the entry above). Domain refusals in the second
  transaction keep their own status (423/403/4xx), and the cached factor-attempt row is refreshed after the native upsert so a 423 and its
  audit row report the right remaining time and attempt count. `LoginConnectionPoolIT`
  adds a 20-way parallel wrong-try test against PostgreSQL.

### 2026-12-06 - The MFA step, identifier-first begin and pre-flight keep one connection (#285)

- `POST /auth/mfa/step` (`VerifyMfaStepService.execute`) is no longer one `@Transactional`
  method. A step runs a transaction that locks the session row and runs the gates; a
  factor checked by a remote service (`VerifyMfaStepHandler.callsRemoteService`: FACE,
  VOICE, PUZZLE, SMS) is verified with no transaction and no pooled connection, and a
  second transaction re-locks the row and applies the verdict only if the session did not
  move on meanwhile (otherwise HTTP 409 `STEP_ALREADY_PROCESSED`). Audit rows, strikes,
  the per-factor clears (K3) and the device upsert run after the transaction ended, each
  on its own single connection; the enrollment probe of the next step runs with none.
- `POST /auth/login/begin` and `POST /auth/login/preflight` are split the same way;
  `LoginAccountStateGuard.enforceLoginAllowed` and `enforceFactorAllowed` read inside the
  caller's transaction and defer their writes. Open-in-view is now off for all four
  login entry points (`LoginOpenInViewConfig`).
- `LoginConnectionPoolIT` covers concurrent final, mid-flow and failed FACE steps and
  concurrent begins with a pool of 2; it needs `RUN_INTEGRATION=true` and a Docker engine
  that Testcontainers 1.20.4 can reach.
### 2026-11-30 - Fail-closed auth-flow lookup + passkey delete without enrollment row (security)

- **Y1 — single-factor downgrade on auth-flow lookup failure.** After the password was verified,
  `AuthenticateUserService` wrapped the tenant default-flow lookup in a broad `catch (Exception)`
  that only logged. A `DataAccessException` (or any other evaluation failure) therefore fell
  through to the single-factor token mint, so a two-step MFA tenant could receive a one-factor JWT
  on a transient DB error. The catch is now narrow: `DataAccessException` → new
  `AuthFlowUnavailableException` (HTTP 503, `AUTH_FLOW_UNAVAILABLE`, audited
  `auth_flow_unavailable`); any other exception → `InvalidCredentialsException` (401, audited
  `auth_flow_evaluation_failed`). Neither path issues an access or refresh token.
- **Y8 (#299) — deleting the last platform passkey returned 500 when no FINGERPRINT enrollment row
  existed.** `WebAuthnCredentialService` auto-revokes the matching enrollment after the last
  credential of a transport class is removed; `ManageEnrollmentService.revokeEnrollment` throws
  `EntityNotFoundException` when the row is missing, and that RuntimeException (even caught in the
  caller) marks the shared transaction rollback-only, so the commit failed and the deletion was
  lost. The service now asks the new `ManageEnrollmentUseCase.hasEnrollment(userId, methodType)`
  first and no-ops when the row does not exist. Delete now returns 204 in that case.
- Tests: `AuthenticateUserServiceTest` (DataAccessException → 503, unknown → InvalidCredentials,
  no token either way) and `WebAuthnCredentialServiceTest` (last platform credential without an
  enrollment row deletes cleanly and never calls `revokeEnrollment`).

### 2026-11-23 - Regression test for the tenant member count (#233)

- The production fix for #233 landed in #203: `ManageTenantService.mapToResponse`
  counts members through `TenantFilterBypass.runWithoutTenantFilter`, so a ROOT/admin
  browsing the tenant list no longer reads every other tenant as 0 members (the
  Hibernate `tenantFilter` used to inject the caller's tenant into the COUNT). The
  issue stayed open without a regression test.
- Added `ManageTenantServiceTest#getAllTenantsCountsEveryTenantsMembers`: two tenants
  with different counts; asserts each response carries its own count and that the
  COUNT for each tenant runs under the bypass. The test fails if the bypass is ever
  removed from `mapToResponse`. No production change in this PR.

### 2026-11-23 - Role entity filters soft-deleted rows (#242)

- `Role.softDelete()` stamps `deleted_at` and clears `is_active`, but the entity had no
  read-side soft-delete guard, unlike `User`, `Tenant` and `UserEnrollment`. Tombstoned
  roles therefore kept appearing in `findById` / `findAll` / `findByTenantId` results,
  role lists and join-to-Role or lazy-proxy paths, and could surface as a 500 in new
  code. Added `@SQLRestriction("deleted_at IS NULL")` to the entity. The explicit
  `...AndDeletedAtIsNull` repository methods stay as defence in depth.
- Lazy-proxy guard: `UserRole.role` (a LAZY `@ManyToOne` with no `@NotFound`) is read
  by `UserRole.isValid()` on login, refresh, `/auth/me` and MFA completion. A proxy to
  a soft-deleted role now resolves to null instead of throwing
  `EntityNotFoundException`; `isValid()` already skips a null role. This protects the
  grants that were left behind before this change.
- `ManageRoleService.deleteRole` now clears the role's `user_roles` rows in the same
  transaction. Otherwise a soft-deleted role would leave an assignment that
  `findById` can no longer load, which the admin could neither see nor revoke.
- `ManageUserRoleService.revokeRoleFromUser` now verifies the ASSIGNMENT
  (`existsByIdUserIdAndIdRoleId`) instead of the live role row, so a grant left by a
  pre-fix delete can still be revoked through the API. Assigning a soft-deleted role
  still answers 404 (the role is not loadable), which is the intended behaviour.
- Known pre-existing limitation, unchanged: `roles` has
  `UNIQUE (tenant_id, name)` across deleted rows (V3 `unique_tenant_role_name`), and
  `createRole` only checks live rows. Re-creating a soft-deleted role's name therefore
  still hits a DB unique violation (23505). `@SQLRestriction` is read-side only and
  does not affect this.
- `RoleSoftDeleteAnnotationsTest` (unit, reflection) fails without the annotation and
  also pins the `@NotFound(IGNORE)` proxy guard, the `deleted_at` mapping and the
  `softDelete()` state transition. `ManageRoleServiceDeleteRoleTest` pins the
  assignment cleanup and the system-role refusal.
  `ManageUserRoleServiceRevokeTest` pins the revoke of a grant whose role is no
  longer loadable.

### 2026-11-30 - X-Forwarded-For trusted only from the measured proxy network (security)

- Every per-IP rate-limit bucket and audit record is keyed by
  `security.TrustedProxyIpResolver` instead of the left-most `X-Forwarded-For` token.
  The TCP peer must be in `app.security.trusted-proxies` before XFF is read at all; XFF
  is then walked right-to-left and the first untrusted hop wins. A client can no longer
  mint a fresh bucket per request (which had disabled the login and MFA-step limits).
- Production defaults are aligned with the measured topology: the proxy network
  `172.18.0.0/16` plus loopback, in both `docker-compose.prod.yml` and
  `application-prod.yml`. Other containers on `backend` (`172.19.0.0/16`) are not
  proxies and keep their XFF ignored. A wrong value fails closed (all clients share
  Traefik's bucket).
- A non-proxy peer that sends XFF is logged at WARN at most once per peer per hour
  (bounded de-duplication map); the header content itself is never logged.
- Tests: `TrustedProxyIpResolverTest`; all 14 `@WebMvcTest` slices import the real resolver
  bean that `RateLimitFilter`/`RateLimitInterceptor` now require.


### 2026-11-30 - K5: anonymous registration no longer trusts request-asserted tenant (security, #297)

- `POST /api/v1/auth/register` is public, so `X-Tenant-ID`, `X-Tenant-Slug` and the
  Host/subdomain — recorded into `TenantContext` by `TenantContextFilter` — are
  caller-controlled. `RegisterUserService` used that asserted tenant as its FIRST
  resolution branch, so anyone could create an account in any tenant that does not
  enforce domain matching.
- The asserted `TenantContext` is now ignored for the whole registration scope: the
  registration runs inside `TenantFilterBypass.runWithoutTenantFilter(...)`, which
  disables an already-enabled Hibernate `tenantFilter`, clears the context for the
  repository calls and restores both (a raw `clear()` would leave a filter enabled by
  an earlier call in the same Session scoping `countByTenantId`/`existsByEmail`).
  The tenant is resolved only from tenant-owned data: a verified/legacy email-domain
  mapping, then the operator-provisioned catch-all tenant, else the registration is
  refused with `EmailDomainNotAllowedException`. Invitations remain token-bound on
  `POST /api/v1/guests/accept` (the tenant is read off the invitation row), and OAuth
  client-scoped sign-in carries its tenant on the verified client — neither path
  calls this use case.
- Catch-all provisioning: production has NO `default` tenant, so the catch-all is the
  existing ACTIVE tenant with slug `fivucsas`. `app.default-tenant-slug` now reads
  `APP_DEFAULT_TENANT_SLUG` (code and prod default `fivucsas`); the var is forwarded in
  `docker-compose.prod.yml`'s explicit `environment:` block (an `env_file:`-only var
  never reaches the container). `DefaultTenantSlugStartupCheck` logs a clear WARN at
  startup when the configured slug is blank, missing or not ACTIVE — it never crashes
  the boot. Behaviour change: the web app must NOT rely on `X-Tenant-ID` for signup.
- Tests: `RegisterUserServiceTest` (spoofed tenant ignored; refusal when nothing
  resolves; verified domain still wins), `RegisterDomainNotAllowedHttpSliceTest`
  (no-Testcontainers HTTP slice: unmatched domain + missing catch-all → 422
  `EMAIL_DOMAIN_NOT_ALLOWED` and `userRepository.save` never called),
  `DefaultTenantSlugStartupCheckTest` (missing/blank/error cases warn without failing
  startup) and `RegisterTenantSpoofingHttpIT` (HTTP: spoofed
  `X-Tenant-ID`/`X-Tenant-Slug`/Host land in the default tenant; the Host case now sets
  `serverName` so it actually exercises the host-spoof branch; invitation token is
  accepted into its own tenant).
### 2026-11-30 - Per-factor login lockout (defect K3, security)

- The 5-attempt lockout counter was account-wide and ANY successful factor reset it. A caller who
  knows the password could loop "fail FACE 4x -> submit the password (counter reset) -> fail FACE
  again" and never trip a lock, so FACE attempts were unbounded.
- Strikes and locks are now kept per `(user_id, auth_method)` in the new `login_factor_attempts`
  table (`V90`). `LoginAccountStateGuard.recordFailedAttempt/recordSuccess` take the
  `AuthMethodType`; a factor success clears only that factor's counter, and every counter is
  cleared only when the whole MFA flow completes (`recordFlowCompleted`, called by the single-step
  login mint and `VerifyMfaStepService.completeMfa`).
- FACE therefore locks on its own 5th failure; a password success no longer buys more FACE
  attempts, and a locked FACE does not block TOTP/OTP/PASSWORD. The legacy account-level
  `users.locked_until` check is retained for existing/administrative locks; it is no longer derived
  from factor failures.
- Concurrency (review F1/F2): the strike counter is mutated by single atomic SQL statements — one
  `INSERT … ON CONFLICT (user_id, auth_method) DO UPDATE SET failed_attempts =
  login_factor_attempts.failed_attempts + 1` that also sets `locked_until` when the incremented
  count reaches the threshold. Parallel FACE failures therefore each count (previously a lost
  update could make 20 parallel attempts count as one) and concurrent first failures can no longer
  collide on the primary key (previously a 500). Resets and the expired-lock clear are plain
  conditional `UPDATE`s and cannot overwrite a concurrently recorded strike.
- Password reset (review F3): clears ONLY the PASSWORD factor's strikes, not every factor — a
  mailbox-controlled reset is no proof of FACE, so it must not release an active FACE lock. The
  clear joins the reset transaction and rolls back with it.
- Tests: `LoginAccountStateGuardTest` (4 FACE failures + password success -> FACE counter stays 4;
  5th FACE failure locks FACE only; password reset keeps an active FACE lock; expired-lock clear;
  flow completion clears all), `LoginFactorAttemptRepositoryQueryTest` (pins the atomic upsert /
  conditional-update SQL shape) and `ResetPasswordServiceTest` (reset calls `recordPasswordReset`,
  never `recordFlowCompleted`). ArchUnit `UserDomainBoundaryTest` baseline refrozen after the
  legitimate line drift (no new class gained a `entity.User` dependency; the old
  `LoginAccountStateGuard` violations were removed).

### 2026-11-13 - Cross-tenant isolation of user-scoped enrollment endpoints (security)

- A TENANT_ADMIN of tenant A could read `GET /api/v1/users/{id}/enrollments` of a tenant-B user
  (with or without a forged `X-Tenant-ID`), and with a forged `X-Tenant-ID: <tenant B>` also read
  `GET .../enrollments/health` and write `POST .../enrollments` and
  `PUT .../enrollments/{methodType}/complete` (external cross-tenant run at `2a0d087`).
- Root cause 1: `RbacPermissionEvaluator.hasPermission(targetId, type, perm)` ignored the target id,
  and a TENANT_ADMIN holds every tenant-scoped permission implicitly. A non-null target id now must
  sit in the caller's tenant: `User`/`user_settings` targets go through the new single guard
  `RbacAuthorizationService.canAccessUser`, `Tenant` targets through `canAccessTenant`, and any other
  target type is refused (fail closed). ROOT stays cross-tenant.
- Root cause 2: `TenantContextFilter` was `@Order(1)`, which is after the Spring Security chain
  (`SecurityProperties.DEFAULT_FILTER_ORDER`), so the client header overwrote the tenant that
  `TenantBindFromAuthFilter` had bound from the token. It now runs before the chain
  (`TenantContextFilter.ORDER`), so the token tenant wins for every non-ROOT caller; the bind filter
  is registered only inside the security chain and logs user ids instead of emails.
- Query-parameter selectors: `GET /api/v1/devices?userId=` and `POST /api/v1/devices?userId=` now
  require `@rbac.canAccessUser(#userId)`. The `?tenantId=` selectors of devices, auth sessions,
  guests and verification were already coerced to the caller's scope for non-ROOT callers.
- Every other `@PreAuthorize` that names a user by id (biometric, OTP/TOTP, QR, WebAuthn,
  user read/update/delete/change-password, user-role read/assign/revoke) now runs its admin branch
  through `@rbac.canAccessUser`; the self branch (`isCurrentUser`) is unchanged.
  `GET /api/v1/users/{id}/roles` had answered 200 to an admin of another tenant.
  `POST /api/v1/guests/{guestUserId}/revoke` and `/extend` now also require
  `@rbac.canAccessUser(#guestUserId)`.
- `POST /api/v1/users/{id}/enrollments` wrote the caller-supplied `?tenantId=` into the new row, so a
  member (self branch) or a same-tenant admin could tag a tenant-A user's enrollment with tenant B,
  exposing that user to tenant B's admins. The row's tenant now always comes from the user's own
  `tenant_id` (new `UserTenantPort`, read with the tenant filter off); `tenantId` is optional, must be
  a tenant the caller may act in (403 otherwise) and must equal the user's tenant (400 otherwise).
  Biometric score recording (`recordBiometricScores`) uses the same rule, so a ROOT switched to
  another tenant no longer tags a row with the switched tenant.
- `GET /api/v1/users/{userId}/roles/all/{roleId}` listed every holder of a global role across
  tenants; non-ROOT callers now get only the holders in their own tenant scope
  (`findByRoleIdWithUserInTenant`).
- Tests: `UserEnrollmentTenantGuardSecurityTest`, `RbacPermissionEvaluatorTargetScopeTest`,
  `TenantContextFilterOrderTest` (unit) and `CrossTenantEnrollmentHttpIT` (Testcontainers, full
  HTTP stack with real JWTs, added to the CI executed-IT gate).
- No tenant outlives a request on a pooled server thread. `TenantContextFilter` skips `/actuator`,
  `/swagger`, `/v3/api-docs` and `/health`, but the security chain still runs there, so an
  authenticated `GET /actuator/health` left the caller's tenant bound and the next anonymous request
  on that thread (for example a public self-registration) ran in it. `TenantContextFilter` now clears
  the context on entry, and `TenantBindFromAuthFilter` restores the tenant it found in its own
  `finally` (`TenantContextThreadLeakTest`).
- `startEnrollment` reads the existing row, and re-reads it after a unique-key race, with the tenant
  filter off and refuses a row tagged with a tenant other than the user's own. A ROOT switched to
  another tenant re-running an existing enrollment had missed the row and failed with a 500.
- Resources named by their own id, not by a user id, were outside the user guard (PF-5 review):
  - `DELETE /api/v1/webauthn/credentials/by-id/{id}` and `/credentials/{credentialId}` were open to any
    authenticated caller of any tenant, a guest included, and also auto-revoked the victim's
    FINGERPRINT or HARDWARE_KEY enrollment. Only the owner, or a caller holding `webauthn:delete`
    whose tenant holds the owner (ROOT: any), may delete now.
  - `DELETE /api/v1/devices/{deviceId}` let a tenant-A admin delete a tenant-B device by UUID.
  - Both go through one new guard, `RbacAuthorizationService.canActOnUserOwnedResource(owner, permission)`
    (owner, or permission plus `canAccessUser`). The service asks it about the row's owner before
    deleting, and a refusal answers 404 like an unknown id, so the response does not reveal the id.
  - `POST /api/v1/guests/{invitationId}/resend` now has the same tenant check as the pending-invitation
    revoke (one shared `requireInvitationInScope`, 404 outside the caller's scope).
  - `POST /api/v1/devices` refuses a `tenantId` other than the user's own tenant (400), so a ROOT can no
    longer tag a tenant-Y user's device with tenant X.
- The domain-layer `ResourceNotFoundException` is now mapped to 404; an unknown credential id had
  answered 500. The mapping is global, not credential-only: `GuestLifecycleService` (unknown
  invitation), `RevokeSessionService` (unknown session), `SwitchMembershipService` (unknown
  membership), `IdentityLinkService` (unknown user, membership or identity), `ManageDeviceService` and
  `WebAuthnCredentialService` all answer 404 where they used to answer 500.
- `POST /api/v1/webauthn/register/verify` took the target user from the request body and stored the
  credential with no owner or tenant check, so a tenant-A user could plant their own public key on a
  tenant-B account with a challenge issued to themselves. It now goes through the same
  `canActOnUserOwnedResource(user, "webauthn:register")` guard (403 otherwise), and
  `POST /api/v1/webauthn/register/options/{userId}` binds the session to that user in Redis
  (`webauthn:reg-user:{sessionId}`, same 5-minute TTL); verify refuses a session bound to anyone else
  without consuming the challenge. A session from the self-service `/register-options` is not bound, so
  it is accepted only by `/register`, as both clients already do.
- Credential delete behaviour change: a caller who is neither the owner nor an admin holding
  `webauthn:delete` in the owner's tenant now gets 404 where it used to get 204, a same-tenant member
  included. Client check (web-app origin/main 6a1b3f1, client-apps origin/main 32085d75): the web-app
  deletes and registers passkeys only for the signed-in user (`WebAuthnEnrollment` from the settings
  and enrollment pages), and its admin `DevicesPage` deletes devices of the admin's own tenant (ROOT:
  any), which the guard still allows. In the mobile client, `DevicesScreen` (not referenced by any
  navigation on origin/main) removes devices from a per-user list, and passkey registration pairs
  `/register/options/{userId}` with `/register/verify` for the same user.
- An enrollment row tagged with a tenant other than its user's answers 409 instead of 500, and
  `recordBiometricScores` reads the row with the tenant filter off, so a ROOT switched to another
  tenant no longer re-starts an ENROLLED row and drops the scores.
- `TenantRlsRegressionTest` is now `TenantRlsRegressionIT`, so the CI Testcontainers lane runs it (it
  was skipped everywhere), and is in the executed-IT gate. Its teardown soft-deletes users (the V53
  trigger refuses a hard DELETE) and its tenant slugs are unique per test.
- Tests: `OwnedResourceTenantGuardSecurityTest` (real method security and services) and an
  `OwnedResources` group in `CrossTenantEnrollmentHttpIT`.

### 2026-11-10 - Public device benchmark intake (Paper A)

- New public, write-only `POST /api/v1/devbench/runs` stores one anonymous run of the
  app.fivucsas.com/devbench benchmark (Facenet512 FP16 in the browser) in `devbench_runs`
  (V89, jsonb payload). No IP, no account id, no location is stored.
- Abuse limits: 30 requests per hour per IP in `RateLimitFilter` (fail-closed when Redis is
  down), 32 KiB body cap read before parsing, allow-listed top-level keys, `uid` always dropped,
  participant name capped at 60 characters, and a global cap of accepted rows per UTC day
  (`APP_DEVBENCH_DAILY_CAP`, default 5000). Kill-switch `APP_DEVBENCH_ENABLED` (503 when false).
- ROOT-only `GET /api/v1/admin/devbench/runs?format=json|csv`; the CSV uses the artifact
  column set and neutralises spreadsheet formulas.

### 2026-11-10 - Tenant auth-method endpoints enforce tenant ownership

- `GET /api/v1/tenants/{tenantId}/auth-methods` and
  `PUT /api/v1/tenants/{tenantId}/auth-methods/{authMethodId}` were guarded only by
  `hasPermission(#tenantId, 'Tenant', 'auth_method:read|configure')`. `RbacPermissionEvaluator`
  ignores the target id and a TENANT_ADMIN holds every tenant-scoped permission implicitly, so an
  admin of tenant B could list and enable/disable tenant A's auth methods. Both now also require
  `@rbac.canAccessTenant(#tenantId)` (ROOT stays cross-tenant), as `AuthFlowController` does.
- `TenantAuthMethodSecurityTest` exercises both endpoints through the real method-security wiring
  (own admin 200, other tenant's admin 403 with the use case never called, member 403, ROOT 200).
- Sweep: no other `hasPermission(#tenantId, ...)` guard lacks the tenant check.

### 2026-11-09 - Face/voice enroll stores the template under the enrolled user's tenant (#284)

- `POST /api/v1/biometric/enroll/{userId}` (image) and `POST /api/v1/enrollment/submit` forwarded
  a null tenant, so biometric-processor stored the row with `tenant_id` NULL; the next login's
  `EnrollmentHealthService` probe (tenant-scoped to the user's tenant) answered "missing" and
  auto-revoked the FACE enrollment (`NEEDS_ENROLLMENT`).
- New `security.BiometricEnrollmentTenantResolver`, the one place the face enroll endpoints
  (image, multi-image, embedding, `/enrollment/submit`) and the voice embedding enroll get their
  bio tenant from: the tenant of the user being enrolled (`UserRepository.findTenantIdById`, the
  same lookup the probe uses), `null` only for a tenant-less user. A client `tenant_id` is no
  longer trusted (kept on the wire, logged and ignored when it differs). The tenant-less
  `enrollFace(UUID, MultipartFile)` and `enrollFaceMulti(UUID, List)` overloads are removed from
  `BiometricServicePort`, so a caller cannot drop the tenant by accident.
- Cross-tenant guard on every enroll endpoint, including the legacy
  `POST /api/v1/biometric/voice/enroll/{userId}` (`assertMayEnroll`): enrolling ANOTHER user
  requires access to that user's tenant (`canAccessTenant`: same tenant or ROOT), else 403; a
  tenant-less subject can be enrolled by itself or ROOT only. "Self" is the same predicate as
  `@PreAuthorize` (`UserSecurityService.isCurrentUser`). An unknown subject is 404 for ROOT and
  403 for anyone else, so user ids of other tenants cannot be probed. The resolver runs in its
  own read-only transaction (`TenantFilterBypass` needs one). Before, the embedding endpoints
  stored under whatever body `tenant_id` was sent.
- Existing templates outside the user's tenant (NULL tenant, or a tenant a client sent before
  this change): when the tenant-scoped face probe says "no", the health check now probes once
  more without a tenant and keeps FACE enrolled if a template exists (WARN log), because bio's
  1:1 verify (`find_by_user_id`) matches on user id only, so those templates still verify.
  Unknown (outage) still fails open. Login needs no data migration. 1:N search does: it reads
  only CENTROID rows of the caller's tenant, and re-enrolling does NOT fix an existing centroid
  (bio's `save()` updates the centroid without touching `tenant_id`; needs a
  biometric-processor change). Until that bio change ships, the backfill in the #284 PR is the only
  way to make those users findable by `/biometric/search`.

### 2026-11-09 - Public client meta reports whether a redirect_uri is registered

- `GET /oauth2/clients/{clientId}/public` takes an optional `redirect_uri` and then
  returns `redirect_uri_allowed` (`OAuth2Client.isRedirectUriAllowed`, the same check
  `/authorize` uses). Without the parameter the response is unchanged. The hosted login
  page (web-app `fix/hosted-login-mobile-return`) uses it so Cancel and its OAuth error
  redirect go only to a registered URI (RFC 6749 section 4.1.2.1). The answer only says
  whether a URI is registered for a client, which `/authorize` already reveals.

### 2026-11-09 - OAuth2 code exchange persists the refresh token it returns

- `OAuth2Service` is `@Transactional(readOnly = true)` at class level and the
  `exchangeCode` overloads had no method-level transaction, so the
  `authorization_code` exchange ran read-only. The refresh token minted inside it was
  saved into a transaction that never flushes: the client received a wire token whose
  row never existed. Every later `refresh_token` grant failed with "Refresh token not
  found or has been revoked" and the mobile app was sent back to sign-in once its
  access token expired. Production evidence: `refresh_tokens` holds no row with a
  `client_id` at all, and family `eec7942c-...` logged for the 2026-11-03 22:02:49
  exchange for `fivucsas-mobile` does not exist. The `exchangeCode` overloads are now
  write transactions; `OAuth2ServiceTransactionBoundaryTest` pins the resolved attribute.
- `OAuth2RefreshTokenPersistenceIntegrationTest` (real PostgreSQL via Testcontainers, real
  Redis) runs the whole path: mint a PKCE code, exchange it, then refresh with the returned
  `refresh_token`. Without the fix it fails with 0 `refresh_tokens` rows for the user; with
  it the row exists and the refresh grant rotates the token.

### 2026-11-09 - FACE step failures are audited with their real cause

- A FACE step that reached the verifier and got `verified=false` was audited as
  `missing_face_image` whenever the client sent an embedding instead of an image (the
  reason was guessed from the request payload, which has no `image` key on the embedding
  path). Seen on production on 2026-11-09 08:22:13. `MfaStepResult` now carries an
  optional handler-reported reason (`MfaStepResult.fail(String)`), the FACE handler
  reports `face_mismatch`, `face_spoof_detected`, `face_verifier_no_verdict` or
  `missing_face_image` (constants in `MfaFailureReasons`), and `VerifyMfaStepService`
  audits that reason. Its payload-based fallback no longer calls an embedding submission
  "missing image".
- `MfaFailureReasons` is now the single definition of every MFA audit reason (20
  constants). `VerifyMfaStepService.resolveFailureReason` and the legacy
  `AuthController.resolveFailureReason` use the constants instead of string literals, so
  the values are unchanged. Tests use the constants; `MfaFailureReasonsTest` is the one
  place that pins the wire values (they are queried in the audit log by name).

### 2026-11-09 - Login no longer starves the connection pool (#285)

- `AuthenticateUserService.execute` (POST `/api/v1/auth/login`) is no longer one
  `@Transactional` method. It held a pooled connection while REQUIRES_NEW audit,
  strike-counter and enrollment-health writes asked for a second one, and while the
  enrollment probe called the biometric-processor over HTTP; about 20 concurrent logins
  (the production pool size) deadlocked Hikari until its 30 s timeout. The login now runs
  a first-factor transaction, then its audit rows (and on a wrong password the strike
  counter in its own transaction), then the enrollment probe with no transaction, then a
  completion transaction (MFA session or tokens), then the device upsert. A thread holds
  at most one connection and none during HTTP.
- New `application.service.transaction.TransactionRunner` / `DeferredEffects`: run work in
  a transaction and run the side effects it queued (audit writes) after that transaction
  ended. `afterCompletion` effects also run after a rollback, so failed-login audit rows
  stay durable as with REQUIRES_NEW; `afterCommit` effects run only on commit.
  When the work joins a caller's transaction, the effects are handed to that transaction
  and run after it completes (`afterCommit` only if it commits).
- `EnrollmentHealthService.validateEnrollments` no longer holds one REQUIRES_NEW
  transaction across the biometric probe: it reads in its own short transaction (still
  isolated from a caller's transaction, as before: it does not see the caller's
  uncommitted writes and cannot mark it rollback-only), probes FACE / VOICE without a
  transaction, and revokes stale rows in a separate short transaction. The login computes
  it once instead of three times per request.
- `LoginAccountStateGuard.recordFailedAttempt` writes its audit row after its own
  transaction ended instead of nesting a second REQUIRES_NEW inside it.
- Per-factor strikes (K3, #308) on the same budget: the PASSWORD factor lock is read
  inside the first-factor transaction (`enforceFactorAllowed` with `DeferredEffects`; the
  audit row and the clearing of an elapsed lock run after it ended), the PASSWORD factor's
  strikes are cleared after that transaction committed, and every factor's strikes are
  cleared after the completion transaction minted the tokens. None of them opens a second
  connection while the login holds one.
- `LoginFactorAttemptRepository.incrementAndLock`: a failure on a factor whose lock has
  already elapsed restarts the count at 1 in the same statement. The next wrong attempt
  after an expired lock can therefore never re-lock at once, even when the deferred
  expired-lock clear did not run.
- `spring.jpa.open-in-view: false`; `LoginOpenInViewConfig` re-registers Spring's
  open-in-view interceptor for every path except `/api/v1/auth/login`, so other endpoints
  (and the tenant-filter aspects that rely on a request-bound EntityManager outside
  transactions) behave as before.
- Behaviour change (PASSWORD Layer-1): the first-factor transaction commits before the
  completion step, so once the password is verified its `last_login_at` update and
  strike-counter reset survive any completion failure (`NEEDS_ENROLLMENT`, a refresh-token
  insert failure, a rollback of the completion transaction); before, they were rolled back.
- Behaviour change (identifier-first Layer-1, config-driven engine only): `/auth/login`
  verifies no factor here, so it no longer resets the strike counter (before, it did on
  the MFA-pending path, which let a bare `/auth/login` undo the strikes of failed
  `/auth/mfa/step` guesses). The first verified factor resets it
  (`LoginAccountStateGuard.recordSuccess`). `last_login_at` is recorded in the completion
  transaction with the MFA session, so a login that ends with no verified factor changes
  nothing on the user row.
- CI: `LoginConnectionPoolIT` is added to the "ITs actually executed" assertion, so a
  rename or gate change cannot skip it silently.
- Scope: `/auth/mfa/step`, `/auth/login/begin` and the `/login/preflight` audit write
  still hold a connection across REQUIRES_NEW writes or biometric HTTP; #285 stays open
  until they are split the same way.
- New `LoginConnectionPoolIT` (pool of 2, 6 concurrent logins over HTTP, password-only and
  PASSWORD then FACE flows, plus a check that no transaction, EntityManager or JDBC
  connection is bound during the biometric probe); it fails on the previous code with
  Hikari connection timeouts.

### 2026-11-04 - Deploys pulled by the mordecai deployer; Hetzner deploy workflow removed

- Removed `.github/workflows/deploy-hetzner.yml`. It deployed over SSH to the
  decommissioned Hetzner box or waited for a self-hosted runner that a public repository
  must not have. Production on mordecai is now deployed by the FIVUCSAS pull deployer
  (`infra/deployer/`), which ships the newest `main` commit with a green `CI` push
  run and rolls back on a failed health check. CI is unchanged.

### 2026-11-04 — Liveness rule for client-side face embeddings, gap Ü2 (`app.auth.face-embedding-liveness.mode`, default AUDIT)

- An embedding carries no frame, so bio cannot run PAD on it. New `FaceEmbeddingLivenessPolicy`
  (`OFF | AUDIT | ENFORCE`, env `APP_AUTH_FACE_EMBEDDING_LIVENESS_MODE`, canary list
  `APP_AUTH_FACE_EMBEDDING_LIVENESS_ENFORCE_TENANTS` = tenant UUIDs that get ENFORCE while the
  global mode is AUDIT; OFF ignores the list). Unknown values parse to AUDIT.
- `FaceVerifyMfaStepHandler`: the only accepted liveness evidence for an embedding is a PUZZLE
  completed earlier in the same MFA session whose ATTESTED identity binding ran and passed on
  exactly this embedding. `PuzzleVerifyMfaStepHandler` stores the SHA-256 of the embedding it
  matched (only on the attested binding-passed path, `app.auth.attested-binding` on for the
  tenant; the non-attested v2 binding check compares client data with client data, so a
  modified client can pass it with a photo-derived embedding, and it pins nothing) in the new nullable `mfa_sessions.liveness_embedding_sha256`
  (migration **V88**; the embedding itself is never stored), and the FACE embedding must have the
  same digest (`LivenessEmbeddingDigest`, constant-time compare). A liveness-only or non-attested
  bound PUZZLE (`PUZZLE_NOT_BOUND`) or a different vector (`EMBEDDING_MISMATCH`) counts as unpaired, like
  `NO_PUZZLE`; the reason goes into the audit row. Paired steps are audited too
  (`FACE_EMBEDDING_PAIRED`, AUDIT and ENFORCE). Unpaired, decided before any matching:
  AUDIT = unchanged + WARN + `FACE_EMBEDDING_UNPAIRED` audit row; ENFORCE + image in the payload =
  image path (bio passive PAD), audit `FACE_EMBEDDING_REROUTED_TO_IMAGE`; ENFORCE + no image =
  non-terminal `{"status":"FACE_IMAGE_REQUIRED","requiredInput":"image",...}` (HTTP 200, no strike,
  no completed method, no step advance, no TTL slide), audit `FACE_IMAGE_REQUIRED`. Image path,
  spoof rule, malformed-embedding fall-through and `completeMfa` unchanged.
- Enrollment (`EnrollBiometricService`, `POST /api/v1/biometric/enroll-embedding/{userId}`):
  AUDIT = unchanged + `FACE_EMBEDDING_ENROLL_UNPAIRED` audit; ENFORCE = self-service embedding
  enroll refused with 409 `{"code":"FACE_IMAGE_REQUIRED"}` (new `FaceImageRequiredException`);
  an administrator (TENANT_ADMIN or ROOT) with `biometric:enroll` who may manage the subject
  (`RbacAuthorizationService.canManageUser`: same tenant and higher user type, or ROOT)
  enrolling another user stays allowed, audited `FACE_EMBEDDING_ENROLL_ON_BEHALF`. The
  permission alone is not enough: the seeded USER and TENANT_EDITOR roles carry it. The mode is decided on the authenticated principal's tenant
  (`EnrollBiometricCommand.livenessTenantId`), never on the client-controlled body `tenant_id`
  (that stays the bio scoping hint), so a canary-ENFORCE user cannot name another tenant to fall
  back to the global AUDIT.
- Default AUDIT in `application.yml`, `application-prod.yml`, `docker-compose.prod.yml`: production
  behaviour is identical. Rollback = set the env var to AUDIT (or OFF) and restart identity.
- Before ENFORCE on any tenant: the web-app must handle `FACE_IMAGE_REQUIRED` (re-send the frame
  once, 409 enroll fallback), mobile clients must be checked, bio must accept image `/verify`, and
  bio `ENROLL_LIVENESS_ENABLED` must be on in production. See `docs/FACE_EMBEDDING_LIVENESS.md`.
- Tests: `FaceEmbeddingLivenessPolicyTest` (new), Ü2 matrix in `FaceVerifyMfaStepHandlerTest`
  (incl. not-bound / mismatch / digest cases), digest pinning (attested only; the non-attested bound PUZZLE pins nothing) in
  `PuzzleVerifyMfaStepHandlerTest`,
  orchestrator ENFORCE journeys in `VerifyMfaStepServiceTest` (bound PUZZLE same vector, liveness-only
  PUZZLE, own-face PUZZLE + victim embedding, non-attested bound PUZZLE + same vector),
  409 / AUDIT / operator / non-admin and cross-tenant permission holders / mismatched-body-tenant cases
  in `EnrollBiometricServiceTest` and `BiometricControllerTest`.

### 2026-11-04 - Email-verification and mail-health flags read from `.env.prod`

- `docker-compose.prod.yml`: `FEATURE_EMAIL_VERIFICATION_ENABLED` and the new
  `MANAGEMENT_HEALTH_MAIL_ENABLED` are interpolated (`${VAR:-true}`), so production sets
  them in `.env.prod` instead of carrying uncommitted edits in the checkout. Defaults are
  unchanged (`true`). Needed for the pull deployer, which fast-forwards the checkout.

### 2026-11-02 — Attested puzzle binding via Android Key Attestation (`app.auth.attested-binding`, default OFF)

- New `docs/ATTESTED_PUZZLE_BINDING.md` (threat model, protocol, checks, revocation,
  config, rollout, iOS App Attest twin).
- CREATE `/auth/mfa/puzzle/session` returns a single-use 32-byte `attestation_challenge`
  (Redis, bound to the MFA + bio puzzle session, TTL 300 s) when the policy is on for the
  tenant and the step has `alsoMatchFaceIdentity`; otherwise unchanged.
- `PuzzleVerifyMfaStepHandler`: with the policy on, a binding-required step needs an
  `attestation` bundle. Verified before the consuming verdict: nonce consumed + bound to the
  MFA session, Android Key Attestation chain (pinned Google roots by SPKI, signatures, name
  chaining, validity, leaf-only KeyDescription, Google status-list revocation with cache +
  configurable fail policy, challenge, TEE/StrongBox, hardware-generated SIGN EC P-256 key,
  verified boot + locked, package + signing-cert SHA-256). After the verdict (now requesting
  bio's `trace_digest`): ECDSA P-256 signature over the canonical (session, nonce, embedding,
  trace digest, binding frame) payload; the matched embedding is exactly the signed one. Any
  failure fails closed and consumes the bio session.
- Hexagonal: `DeviceAttestationVerifierPort` (+ `AndroidKeyAttestationVerifierAdapter`, strict
  in-house DER parser, BouncyCastle not needed), `AttestationChallengePort`
  (+ `RedisAttestationChallengeAdapter`). No Flyway migration.
- Tests: real device chains from `android/keyattestation` testdata (Apache-2.0, NOTICE
  alongside), synthetic chains for negative paths and the chain-extension attack, end-to-end
  handler tests, golden payload vector shared with client-apps and bio.

### 2026-11-01 — PUZZLE contract v2: security-review fixes (bio flag `PUZZLE_TRACE_V2_ENABLED`, default OFF)

- **S2 create cap:** `POST /auth/mfa/puzzle/session` counts bio puzzle sessions per MFA
  session token (Redis INCR, key = SHA-256 of the token, 30 min TTL, new
  `PuzzleSessionGuardPort` + `RedisPuzzleSessionGuardAdapter`). The 4th create → 429
  (`RateLimitExceededException`, the global handler's shape); counted before the bio call;
  counter store down → 503 (fail closed, the counter IS the cap). Stops resetting bio's
  3-attempt per-session cap by creating fresh sessions.
- **S5 version handshake:** CREATE records the trace contract bio advertised
  (`trace_contract` "v2", else "v1"). When binding is required the handler fails closed
  unless bio's verdict carries `binding_checked: true`, EXCEPT for sessions recorded as v1
  (bio flag OFF), which keep the legacy behaviour; an unknown record is treated strictly.
  Binding-off steps never consult the record.
- **S6 binding-frame bounds:** `extractBindingFrame` applies bio's bounds (96 ints,
  |coord| ≤ 20000, 0 ≤ t ≤ 2^53 integral, optional frame dims 64..8192). A malformed frame,
  or a missing one on a non-v1 session, fails in identity and the bio session is CONSUMED
  via a plain verdict call (no longer forwarded as null / left live).
- CREATE now also sends `require_identity_binding` (= `alsoMatchFaceIdentity`) so bio keeps
  face windows only when binding can be required (new 6-arg `createPuzzleSession` default
  method; the 5-arg form is unchanged).
- **N1:** orphaned Javadoc in `PuzzleVerifyMfaStepHandler` fixed.
- **N4:** unsatisfiable v2 challenge types (`light`, `shape_trace`, `hold_position`) are
  filtered by bio at CREATE (it alone knows the session will be v2); if none remain bio
  returns 400, which this proxy surfaces as its existing 502 "Could not create puzzle session".
- **B1 wording:** "split-capture binding" → "binding-frame consistency check": it only
  checks the client-declared frame against the client's own trace, a modified client can
  pass it, and real binding needs server-observed image data or attested capture. Wire
  fields (`binding_frame`, `require_identity_binding`) unchanged.

### 2026-11-01 — PUZZLE contract v2: forward the binding frame (binding-frame consistency check)

- `PuzzleVerifyMfaStepHandler` now resolves the identity-binding requirement
  (`puzzleConfig.alsoMatchFaceIdentity` AND `ClientSideEmbeddingPolicy`) BEFORE the
  liveness verdict and, when required, calls the new
  `BiometricServicePort.getPuzzleVerdictWithBinding`, which adds
  `require_identity_binding:true` + the client `binding_frame` (sanitized to
  `{t, f[96 ints]}`, malformed → null) to bio's verdict body. Under biometric-processor
  puzzle contract v2 (`PUZZLE_TRACE_V2_ENABLED`) bio then requires the embedding's
  source frame to lie inside a verified face-challenge window of the same session;
  bio v1 ignores the fields. Binding-off steps keep the 3-arg verdict.
- The challenge SUBMIT proxy already forwards the body verbatim (only `sessionToken`
  is stripped), so v2 landmark traces need no api change; bio's schema bounds them
  (≤200 frames, fixed landmark counts).
- Tests: +4 handler, +2 adapter. `mvn test`: 1847 run / 0 fail / 0 error / 67 skip.
### 2026-11-01 — CI: tenant-isolation IT gate now catches a silently skipped class

The "Assert tenant-isolation ITs actually executed" step summed only the Surefire
`tests=` attribute. With `RUN_INTEGRATION` unset, a class-level
`@EnabledIfEnvironmentVariable` makes Surefire 3.5.x + JUnit 5 write `tests="N"
skipped="N"` (one skipped testcase per method), not `tests="0"`, so the gate passed
a fully skipped class. Verified with a real Surefire 3.5.3 / JUnit 5.11.4 probe
project. Latent only: CI sets `RUN_INTEGRATION=true`, so no IT was actually skipped.

- Gate moved to `scripts/ci/assert-its-executed.sh`; a class passes only when
  `tests - skipped >= 1` over its top-level and `@Nested` reports.
- `scripts/ci/test-assert-its-executed.sh` fault-injects the gate on real Surefire
  reports (healthy, unset variable, missing report, nested-only, all-zero) and runs
  in CI before the gate.
- No production code change.
### 2026-11-02 — User delete now erases biometric templates (transactional outbox, V87)

Deleting a user (`ManageUserService.deleteUser`) only soft-deleted the `users` row;
the face + voice templates held by biometric-processor were never removed, and the
optional `SoftDeletePurgeJob` (default OFF) only cascades identity-DB tables
(GDPR Art. 17 / KVKK erasure gap).

- **V87 `biometric_deletion_outbox`** (`id, user_id, tenant_id, method, created_at,
  attempts, last_error, next_attempt_at, completed_at`). `UNIQUE(user_id, method)` +
  `INSERT ... ON CONFLICT DO NOTHING` makes enqueue idempotent; NO FK to `users` so a
  hard purge never cascades a pending intent away. Not tenant-filtered (system queue).
- **Enqueue:** `deleteUser` enqueues FACE + VOICE in the SAME transaction as the soft
  delete; `SoftDeletePurgeJob.purgeBatch` enqueues again (no-op if present) BEFORE the
  hard delete, covering users soft-deleted before V87.
- **Drain:** `BiometricDeletionOutboxWorker` (ShedLock `BiometricDeletionOutboxWorker_drain`,
  every 60 s) calls `BiometricServicePort.deleteFace/deleteVoice`. Success or bio 404
  (nothing enrolled) → `completed_at`; any other outcome → `attempts+1`, `last_error`,
  `next_attempt_at = now + 60 s * 2^attempts` (capped 6 h); parks after
  `max-attempts` (default 10) with an ERROR log.
- `BiometricServiceAdapter.deleteFace/deleteVoice` now map bio 404 to
  `{success:false, notEnrolled:true}` (the user-facing delete endpoints still report
  `success=false`; only the message text changes from "service error" to "No ... enrollment found").
- Kill-switch `APP_BIOMETRIC_DELETION_OUTBOX_ENABLED` (default `true`, passed in
  `docker-compose.prod.yml`); `false` pauses draining only, intents keep accumulating.
- The purge default (`APP_PURGE_SOFT_DELETE_ENABLED=false`) is UNCHANGED (operator
  decision); biometric erasure no longer depends on it.
- Tests: `BiometricDeletionOutboxWorkerTest` (11), `BiometricDeletionOutboxAdapterTest` (2),
  +2 `ManageUserServiceTest`, extended `SoftDeletePurgeJobTest`, +3 `BiometricServiceAdapterTest`.
  Migration replayed on a fresh PostgreSQL 16 + pgvector (all migrations + test fixtures OK).
- Branch also merges `fix/audit-logs-partition-time-bomb` (PR #277) so integration CI can go green.

### 2026-11-01 — SECURITY: legacy `/api/v1/auth/sessions` step-order and password-identity checks

The anonymous legacy multi-step login path (`POST /auth/sessions`, `POST /auth/sessions/{id}/steps/{n}`,
`ExecuteAuthSessionService`) mints access + refresh tokens when the last step completes. Two gaps:

1. **Steps were not forced into flow order.** `completeStep` accepted any step number;
   `findNextRequiredStep` only looks at later steps, so submitting the LAST step directly
   completed the session with earlier steps (e.g. PASSWORD) still pending.
   Now the requested step must be the lowest-order unfinished step (FAILED stays retryable),
   else `DomainStateConflictException` (409) and an AUDIT log line.
2. **PASSWORD step did not check identity.** A session started with a victim's email stayed
   bound to the victim while the PASSWORD step validated whatever email/password the step data
   named, so an attacker's own credentials passed the step for the victim's session.
   Now, when the session is already bound to a user, the PASSWORD step's authenticated
   `userId` must equal it (`AuthSession.isBoundToUserId`), else the step fails as
   "Invalid credentials".

Impact depends on each tenant's default APP_LOGIN flow: (2) alone is a full account takeover for
any tenant whose default flow is PASSWORD-only; (1) reduces any multi-step flow to its last factor.
The primary `/auth/mfa/step` path is not affected. Unit tests: 4 regressions in
`ExecuteAuthSessionServiceTest`; full unit suite 1845 run / 0 fail.

### 2026-06-07 — Authorization IDOR / PII-leak / abuse-throttle hardening + test-suite green-up

Three PRs merged to `main` on this date (HEAD ~`3aafc69`):
1. **Authorization hardening (#211).** Closes a set of object-level authorization
   gaps where endpoints trusted a body/path-supplied `userId` or relied on
   permission-only SpEL that ignored the target, plus Turkish-locale casing bugs on
   security identifiers and an OTP-send abuse vector. Deferred follow-ups are tracked
   as issues #231 (FORCE-RLS) and #232 (target-aware `RbacPermissionEvaluator`).
2. **Test-suite green-up + boundary hardening (#210).** Behavior-preserving test +
   boundary fixes. **No production runtime behavior changes; no DB migration; no
   security/crypto semantics altered** beyond the locale fixes called out below.
3. **`.env.hetzner` hygiene (#209).** Untracked the stale git-tracked `.env.hetzner`
   (`git rm --cached`) + hardened `.gitignore`. The leaked blob (`f9f0f2d`) holds
   STALE GCP-era creds (verified by SHA-256 fingerprint), NOT live secrets — live
   secrets are in the never-committed `.env.prod`. Emergency rotation was NOT
   required; the 2026-06-06 runbook stands for any future *live* leak.

**Post-merge unit suite is GREEN: `mvn -o test` → 1670 run / 0 failures / 0 errors /
67 skipped** (the #210 session reported 1648 before #211's tests landed; the 67 skipped
are Testcontainers/DB integration tests, not runnable with Docker off). The ArchUnit
`entity.User` boundary baseline was legitimately refrozen during the #211 merge
(18 stale lines removed, 0 grandfathered).

> **CI gap (P0) — RESOLVED 2026-06-12 (PR #221).** The other required check on `main`,
> `Integration tests (Testcontainers)`, was broadly red in CI
> (`AuthenticationFlowIntegrationTest`, `UserApiIntegrationTest`,
> `CrossTenantIsolationIT`) so these PRs were admin-merged (`--admin`). PR #221 greened
> the lane (test-only fixes: stale `@Filter` expectations, test catch-all tenant, rate-limit
> bucket resets, status-code assertions, `@Nested` shard summation) — `--admin` is no
> longer needed for api merges.

#### Authorization hardening (#211)

- **[CRITICAL] NFC enroll IDOR** (`POST /api/v1/nfc/enroll`,
  `ManageNfcCardService.enrollCard`). The endpoint was `isAuthenticated()`-only and
  took the target `userId` from the body, so any authenticated user could enroll —
  or, via `reauthorize`, reactivate/reassign — a card for ANY user in ANY tenant.
  Now: self-enroll is always allowed; enrolling for another user requires the
  `device:create` admin permission AND the target's tenant must be within the
  caller's manageable scope (`TenantScopeResolver`); the privileged `reauthorize`
  transition ALWAYS requires `device:create` (never the body flag alone).
- **[HIGH] NFC removal IDOR** (`DELETE /api/v1/nfc/{userId}` →
  `removeAllUserEnrollments`). Was `isAuthenticated()`-only with no ownership check
  (mass-deactivation of another user's cards). Now restricted to self, or
  `device:create` admin within the target's tenant.
- **[HIGH] user_settings cross-tenant IDOR** (`/api/v1/users/{userId}/settings`
  and the notifications/security/appearance sub-resources). The
  `hasPermission(#userId, 'user_settings', ...)` SpEL routes through
  `RbacPermissionEvaluator`, which IGNORES `#userId` — a TENANT_ADMIN of tenant A
  could read/write (incl. the `security` section) any user's settings in any
  tenant. Added `UserController.assertCanAccessUserSettings` (self, or target
  tenant within caller scope) + a defense-in-depth `tenant_id` column (Flyway
  **V84**) and `@Filter(tenantFilter)` on `UserSettings`; write paths populate
  `tenant_id` from the owning user.
- **[HIGH] enrollment retry/delete tenant bypass** (`POST .../{id}/retry`,
  `DELETE .../{id}`). `findById`/`existsById`/`deleteById` are PK ops that bypass
  the Hibernate `@Filter(tenantFilter)`, so a TENANT_ADMIN of tenant A could
  retry/delete tenant B's enrollment. Both paths now re-check the loaded
  enrollment's tenant against the caller's scope (404 for a foreign row, mirroring
  `getEnrollmentById`).
- **[MED] push-token IDOR** (`POST /api/v1/devices/push-token`). The endpoint
  trusted a body `userId`, letting any user redirect the approve-login push
  channel for another user's device. Now bound to the authenticated principal;
  the body `userId` is ignored.
- **[MED] NFC PII leak** (`POST /api/v1/nfc/verify`, `GET /api/v1/nfc/user/{userId}`).
  Both returned owner name/email and were `isAuthenticated()`-only. Now gated on
  `device:read` + tenant-scoped (mirroring `/search/{serial}`); `verify` filters a
  card whose tenant the caller cannot access (ROOT keeps the global view).
- **[MED] Turkish-locale security casing.** Replaced bare `toUpperCase()`/
  `toLowerCase()` with `Locale.ROOT` on `RbacPermissionEvaluator`, both
  `Permission` classes (entity + domain), `entity.User`/`domain.User.hasAnyRole`,
  `BiometricConsentService`, `AuthSessionController`, and **`NfcSerial.canonicalize`**
  (a security-relevant identifier normalizer — additionally found during this task;
  on a tr-TR JVM `"VALIDSERIAL"` canonicalized to `"VALİDSERİAL"`, so a stored card
  never matched a verify).
- **[MED] OTP-send throttle.** Added a dedicated per-identifier (per-victim) send
  bucket `OtpService.acquireSendSlot` (3 sends/min, Redis `INCR`, fails open),
  applied at the start of `/auth/mfa/send-otp`, `/auth/2fa/send`,
  `/auth/2fa/send-sms`, and `/auth/send-phone-verification` so a single phone/email
  cannot be SMS-bombed/flooded regardless of source IP (the generic per-IP limiter
  is too loose and NAT-shared).
- **ArchUnit `entity.User` boundary baseline** (`archunit_store/...`) was refrozen.
  The `FreezingArchRule` store matches by exact line number and had drifted stale
  against `main` (e.g. `OAuth2Service.exchangeCode` → `buildTokenResponse`/
  `refreshAccessToken`, plus other untouched classes), so it reported 63 spurious
  "new" violations. The refrozen baseline's only net-new boundary crossings caused
  by this change are the justified NFC-authz guards in `ManageNfcCardService` and
  `DeviceController.updatePushToken`; no new unjustified violation was hidden.
- **Tests:** focused service/slice/Mockito tests per guard (Docker-off):
  `ManageNfcCardServiceTest` (enroll/remove/list/verify authz), `UserSettingsAuthzTest`,
  `EnrollmentControllerTest` (cross-tenant retry/delete → 404), `OtpServiceTest`
  (send-throttle), `TurkishLocalePermissionCasingTest`.
- **Deferred (NOT done here):** Postgres `FORCE ROW LEVEL SECURITY` / DB-role change
  (shared superuser across ~6 apps — infra task); making `RbacPermissionEvaluator`
  honor the `#userId` target generically. See the findings doc.

#### Test-suite green-up + Turkish-locale & boundary hardening (#210)

- **NFC serial — Turkish-locale casing fix.** `domain.model.NfcSerial` canonicalize
  now upper-cases with `Locale.ROOT` instead of the JVM default locale. Under the
  `tr_TR` locale (the build/runtime default here), bare `toUpperCase()` maps `i → İ`
  and would corrupt a hex serial / break `matches`/`valueOf`-style comparisons. The
  canonical stored form (UPPER-hex, no separators) is now locale-independent so a
  mobile-enrolled card still matches a web verify regardless of server locale.
- **OAuth2 token mint routed off `entity.User` (ArchUnit boundary).** OAuth2 token
  minting no longer imports the `entity.User` JPA type directly; it goes through a new
  `OAuth2TokenMintPort` (application input port) implemented by
  `infrastructure/oauth2/OAuth2TokenMintAdapter`. This satisfies the
  `UserDomainImportBoundaryTest` / `UserDomainBoundaryTest` ArchUnit rules (no
  `entity.User` imports outside `infrastructure/`/`repository/`/`entity/`) and keeps the
  dual-User-model anti-pattern from drifting back. No change to minted token contents.
- **WebAuthn test fix — `completeEnrollment` → `autoBindEnrollment` rename
  reconciliation.** `WebAuthnCredentialService.autoCompleteWebAuthnEnrollment` was
  migrated to call the idempotent, own-transaction `ManageEnrollmentUseCase.autoBindEnrollment(userId, methodType)`
  (the create-if-missing upsert that fixed the first-time-fingerprint
  `UnexpectedRollbackException` / "Beklenmeyen bir hata"), but `WebAuthnCredentialServiceTest`
  still verified/stubbed the removed 3-arg `completeEnrollment(userId, methodType, "{}")`.
  Three tests were red (2 "Wanted but not invoked" + 1 `UnnecessaryStubbingException`):
  `platformTransportTriggersFingerprintEnrollment`, `roamingTransportTriggersHardwareKeyEnrollment`,
  `swallowsEnrollmentFailure`. Fixed the **test** to assert the current production API
  (`autoBindEnrollment(userId, methodType)`); production code left unchanged. The
  separate `ManageEnrollmentUseCase.completeEnrollment(...)` overloads remain in use by
  the start→complete enrollment flow and are unaffected.

### 2026-06-03 — Face-enrollment flag-consistency (fixes the "enrolled-but-412" class)

Several enroll paths persisted a FACE embedding in the biometric-processor store
but failed to flip the denormalized `users.is_biometric_enrolled` boolean that
`/biometric/verify` gates on, so affected users got HTTP **412 BiometricNotEnrolled**
on verify despite a real template. Fixed the write paths + added a reconciler to
repair already-inconsistent rows. **No production DB was modified by this change.**

- **Atomic multi-image enroll.** `POST /biometric/enroll/multi` now runs the bio
  enroll + score recording + `is_biometric_enrolled` flag-flip inside ONE
  `@Transactional` service method (`EnrollBiometricService.enrollFaceMulti`),
  mirroring the single-image `execute()`. The controller previously made two
  loose, non-transactional calls and flipped the flag on a fragile
  `!Boolean.FALSE.equals(success)` check; success is now
  `Boolean.TRUE.equals(success)` (with a tolerant `"true"` string fallback) so a
  missing/null/ambiguous result never flips the flag speculatively. Response
  contract unchanged.
- **Legacy `submitEnrollment` flag-flip.** `POST /enrollment/submit` used to
  enroll the embedding but never flip the flag (guaranteed-412 users). It now
  routes the flip through the canonical, idempotent, transactional
  `EnrollBiometricUseCase.markBiometricEnrolled`; the existing
  `recordBiometricScores` call already creates/completes the `user_enrollments`
  FACE row, matching the canonical path.
- **Reconciliation mechanism (code only — NOT run against prod).** New
  ROOT-gated `POST /api/v1/admin/biometric/reconcile-enrollment-flags`
  (`BiometricReconcileAdminController` → `BiometricEnrollmentReconciler`),
  **dry-run by default** (`apply=true` to write). It scans users with the flag
  `false`, and for each one the bio store CONFIRMS holds an embedding
  (`BiometricServicePort.hasEnrollment(userId, tenant)`, backed by the existing
  bio `/embeddings/export`), flips `false → true`. Idempotent, fail-closed (any
  bio error → no flip), and never sets a flag to `false` (cannot lock anyone out).
- **Verify gate TODO.** Added a code TODO in `VerifyBiometricService` noting the
  better long-term fix (gate on actual embedding presence, not the denormalized
  boolean). The security-sensitive verify gate is **not** changed in this PR.

### 2026-05-30 — Config-driven login engine (task #16, A+B+C+F+G)

**Ships DARK — feature-flagged, default OFF, instantly revertible without a
redeploy.** `ConfigDrivenLoginPolicy` gates the entire behavior change:
- `app.auth.config-driven-login` (env `APP_AUTH_CONFIG_DRIVEN_LOGIN`, default
  **false**) — master switch. When OFF, login is **byte-identical to the legacy
  password-first behavior**: the hard password gate stays, usernameless entry
  points (passkey/QR) mint tokens directly, and `login-config` advertises the
  single-step PASSWORD shape so the UI behaves exactly as today.
- `app.auth.config-driven-login-tenants` (env
  `APP_AUTH_CONFIG_DRIVEN_LOGIN_TENANTS`, CSV of tenant UUIDs) — per-tenant
  **canary**: enable the new engine for one tenant in prod before the global
  flip. Invalid UUIDs are skipped with a warn (never widens rollout / crashes).
- Rollout: dark → staging soak → canary one tenant → global. Kill = unset the
  flag (no rebuild/rollback).

When ENABLED, login is driven by the tenant's default `APP_LOGIN` flow. The hard
pre-flow password gate in `AuthenticateUserService` is replaced by the tenant's
configured Layer-1 method (PASSWORD verified inline as step 1 when Layer-1
includes it — observable behavior UNCHANGED for PASSWORD-first tenants;
otherwise the `MfaSession` starts at step 1 with that identifier-first method
and `VerifyMfaStepService` runs it). Backward-compatible: PASSWORD-first flows
(e.g. Marmara) and the cross-tenant isolation ITs are unchanged/green.

- **A — data model (V73).** New `AuthMethodType` PASSKEY + APPROVE_LOGIN
  (seeded), new `auth_methods.supports_usernameless` (TRUE for
  PASSKEY/APPROVE_LOGIN/QR_CODE); `chk_auth_method_type` widened (full V28 list
  preserved). PASSKEY = discoverable mode of WebAuthn; APPROVE_LOGIN =
  number-matching mode of the QR cross-device-approval method (G).
- **B — usernameless INTO the flow.** `DeviceController.passkeyAuthenticate`,
  `ApproveLoginService.decide`, and `QrSessionService.approveSession` no longer
  mint tokens the instant the factor verifies. They resolve the user, then
  bridge through the new `UsernamelessLoginFlowService` into the tenant default
  `APP_LOGIN` flow: if Layer-2+ steps remain → open an `MfaSession`
  (currentStep=2, completedMethods=[that Layer-1 method]) and return
  `MFA_PENDING`; mint only when the flow is 1-step/none. `amr` accumulates the
  Layer-1 method (PASSKEY→`hwk`, APPROVE_LOGIN/QR_CODE→`mca`) plus later steps.
  QR approve also now mints a REAL rotating refresh token (was a placeholder
  UUID). When the engine is OFF, QR/passkey/approve-login mint exactly as before
  (QR keeps its legacy `JwtService` + placeholder-UUID path).
- **C — `GET /api/v1/auth/login-config?tenantId=<uuid>`** (unauthenticated,
  permitAll). Returns the FROZEN public login contract — `{tenantId, tenantName,
  layer1:{methods:[{type,usernameless,requiresEnrollment}],identifierRequired},
  totalSteps, laterSteps:[{order,methods}]}` — with NO internal IDs. No default
  flow → implicit single-step PASSWORD config.
- **F — default-impact (`computeDefaultImpact`).** Usernameless Layer-1 factors
  no longer count as a lockout risk (the factor proves its own enrollment); new
  `noRecoveryWarning` field flags a flow with no PASSWORD step where every
  required step is a single usernameless factor with no alternative. (Admin
  advisory analysis — not gated by the login flag.)
- **Reversibility.** Migration V73 is ADDITIVE only (new enum values + a
  `supports_usernameless` column defaulting false + a widened CHECK); it
  alters/drops no existing columns or rows, so a roll back to the prior image
  keeps working. Combined with the default-OFF flag, the change ships with zero
  runtime effect until an operator opts a tenant in.
- ArchUnit `UserDomainBoundaryTest` baseline refrozen for the new
  `UsernamelessLoginFlowService` (entity-`User` use mirrors `AuthenticateUserService`).

### 2026-05-30 — Stabilize-&-harden backlog (P1-1 + P1-5, DEPLOYED)

- **P1-1 (PR #155/#156)** — cross-tenant isolation ITs promoted to a REQUIRED CI
  gate: the `integration-tests` job runs `-Dtest='*IntegrationTest,*IT'`, blocks
  (no `continue-on-error`), and asserts they executed. 3 unit tests fixed to
  unblock `needs: test`. Operator must add the `Integration tests (Testcontainers)`
  required status check in branch protection.
- **P1-5 (PR #157, DEPLOYED)** — Flyway chain made DR-safe from a fresh database:
  V29 rewritten to resolve Default-Login flow + EMAIL_OTP by natural keys (was
  prod-only hardcoded UUIDs); fixed V40 pkey collision + V40/V41
  `COMMENT 'a'||'b'` syntax. Chain now applies 71/71 from an empty DB. Shipped via
  a one-time `flyway repair` (validate-on-migrate=true). See
  `docs/RUNBOOK_FLYWAY_V29_REPAIR.md`.

### 2026-05-29 — DNS-TXT email-domain verification + default-role-on-join (V64)

Backend only (frontend DNS-verify UI ships separately).

- **DNS-TXT domain-ownership verification.** A tenant admin can now PROVE
  ownership of a claimed email domain via a DNS TXT record, flipping
  `tenant_email_domains.verified` to `true`. Only verified domains auto-bind other
  registrants / satisfy `enforce_domain_matching` (V62) / lift onboarding trial
  caps. Two NEW endpoints (gated `@rbac.isTenantAdmin() and @rbac.canAccessTenant`,
  ROOT cross-tenant):
  - `POST /api/v1/tenants/{tenantId}/email-domains/{domain}/verification` —
    generates (or returns the existing) token and returns the TXT record to
    publish. Record name `_fivucsas-verify.{domain}`, type `TXT`, value
    `fivucsas-domain-verification={token}`. Idempotent.
  - `POST /api/v1/tenants/{tenantId}/email-domains/{domain}/verify` — performs a
    DNS TXT lookup; on a match sets `verified=true` and clears the token. Returns
    `200 {verified:true}`, `422 {verified:false, reason:"RECORD_NOT_FOUND"}`
    (absent/mismatch), or `409 {verified:false, reason:"NO_CHALLENGE"}` (no token
    yet). DNS lookup uses the JDK JNDI DNS provider behind a `DnsTxtLookupPort`
    (no new dependency); NXDOMAIN/timeouts degrade gracefully to not-verified.
    Verification is audit-logged under the acting admin's user id (or null), never
    the tenant id (avoids `audit_logs_user_id_fkey`).
- **default-role-on-join (in-platform JIT).** New per-tenant
  `tenants.default_member_role` (settable via `PUT /api/v1/tenants/{id}`, surfaced
  in the tenant response). When a registrant auto-joins a tenant via a VERIFIED
  email domain, `RegisterUserService` assigns that role (falls back to the seeded
  `USER` role if unset). Best-effort — never rolls back registration. NOTE: this
  scopes "JIT" to in-platform auto-provisioning; true external-IdP/SSO JIT does not
  apply (this platform IS the IdP, not a federation consumer).
- **Migration V64** — `tenant_email_domains.verification_token` +
  `verification_requested_at`; `tenants.default_member_role`. All nullable,
  idempotent (`ADD COLUMN IF NOT EXISTS`), no backfill (defaults preserve current
  behaviour).
- Verified-only auto-bind reuses `findByIdEmailDomainIgnoreCaseAndVerifiedTrue`
  (V63). ArchUnit `UserDomainBoundaryTest` baseline shrank (RegisterUserService
  `entity.User` call surface reduced); default-role assignment routes through a
  new `MemberRoleAssignmentPort` infrastructure adapter to keep the boundary clean.

### 2026-05-29 — Admin 500 fixes, guest-invite email, SUPER_ADMIN /auth/me, tenant email-domain management (5 PRs)

Squash-merged to `main`:

- **PR #115** `fix/admin-500s-2026-05-29` — two production admin 500s:
  - Auth Flows "Make Default" hit `23505 uq_auth_flow_default` (the partial unique
    index). `ManageAuthFlowService` now dethrones the current default via
    `saveAndFlush` so the index slot is freed per-statement before the new default
    claims it.
  - `GET /enrollments` 500'd via `EntityNotFoundException` when an enrollment's
    `User` proxy pointed at a soft-deleted/missing row — the first bad row aborted
    the whole list. `EnrollmentQueryService` now force-inits the proxy in a
    try/catch and renders null user fields instead.
- **PR #117** `feat/enrollment-admin-gaps-2026-05-29` — admin visibility gaps:
  - Enrollments list now surfaces the raw `user_id` for soft-deleted owners (name
    and email stay null).
  - NEW advisory endpoint `GET /api/v1/tenants/{tenantId}/auth-flows/{flowId}/default-impact`
    — set-default lockout guardrail. Returns
    `{activeUsers, usersAtRisk, methods[{method, choice, enrolledUsers, missingUsers}]}`,
    derived by comparing each flow's required non-PASSWORD methods (CHOICE = any-one)
    against per-user ENROLLED methods. Surfaced as a warning in the web-app
    "Make Default" dialog.
- **PR #119** `feat/guest-invite-email` — guest invitations now **send email**.
  `EmailService.sendGuestInvitation` delivers the accept link (built from the new
  `app.frontend-base-url` config); previously the accept endpoint and token existed
  but the guest never received the link. NEW endpoint
  `POST /api/v1/guests/{invitationId}/resend` re-sends a pending invitation.
- **PR #120** `fix/super-admin-auth-me-500` — `GET /auth/me` no longer 500s for
  `SUPER_ADMIN`. The domain `Role` model no longer requires a tenant for global
  system roles, so `SUPER_ADMIN` (whose `tenant_id` is NULL) maps cleanly.
- **PR #121** `feat/tenant-email-domain-management` — tenant email-domain
  management:
  - NEW endpoints `GET /api/v1/tenants/{tenantId}/email-domains`,
    `POST /api/v1/tenants/{tenantId}/email-domains`,
    `DELETE /api/v1/tenants/{tenantId}/email-domains/{domain}`, and
    `PATCH /api/v1/tenants/{tenantId}/email-domains/{domain}/primary`.
  - **V62** `V62__tenants_enforce_domain_matching.sql` — adds
    `tenants.enforce_domain_matching BOOLEAN NOT NULL DEFAULT false` (opt-in).
    When enabled, `RegisterUserService` rejects registrants whose email domain is
    not in the tenant's allowed domains with HTTP 422; when disabled, registration
    is unrestricted (today's behaviour).

### 2026-05-11 — Flyway V58–V60 (ops / DB hygiene)

- **V58** `V58__oauth2_clients_secret_rotation.sql` — adds `previous_secret_hash`
  + `previous_secret_expires_at` columns to `oauth2_clients`. Backs the new
  `POST /api/v1/oauth2/clients/{id}/rotate-secret` endpoint: after rotation the
  old secret remains valid for 24 h so deployed integrations can roll over without
  downtime.
- **V59** `V59__backfill_audit_logs_tenant_id.sql` — backfills `audit_logs.tenant_id`
  NULLs (140/1107 rows in prod, 12.6%) and introduces a "system" sentinel tenant
  as the fallback owner for system-generated events. Prod NULL count 140 → 0 after
  apply.
- **V60** `V60__drop_refresh_tokens_token_plaintext.sql` — drops the
  `refresh_tokens.token` plaintext column. The hashed wire-format
  `<id>.<secret>` / `token_secret_hash` has been the live path since V55
  (2026-05-02); V56 was a reserved no-op placeholder ensuring chain contiguity.
  Prod rebuilt and healthy with V60 applied.

### Operator notes (updated 2026-05-28)

- **V60 applied in prod.** The 2026-05-04 "rebuild PENDING" note is resolved —
  prod has been rebuilt and V56 through V60 are all applied and healthy.
- V57 (pg_partman) is fail-soft, so a rebuild is safe even without
  `pg_partman` installed in the postgres image — the migration logs a
  `RAISE WARNING` and returns. To opt out explicitly:
  `ALTER DATABASE identity_core SET app.skip_partman_v57='on';`
- Senior DB review (`SENIOR_DB_REVIEW_2026-05-04.md`) Appendix C lists 7 prod
  queries that need Hetzner SSH to answer.

### 2026-05-04 — Quality + senior-DB-review wave (9 PRs)

Squash-merged to `main`:

- **PR #63** `arch/user-domain-boundary-archunit` (`432b4d3`) — ArchUnit guard
  freezing direct `entity.User` imports outside `infrastructure/`/`repository/`/
  `entity/`. Implements T2.2 from `ROADMAP_OPTIMIZED_2026-05-02.md`.
- **PR #64** `feat/jwt-kid-registry` (`2d958c5`) — `HsKeyRegistry` component +
  `JwtService` kid stamping + JWS `keyLocator` per-kid lookup. Backward-compat:
  legacy `JWT_SECRET` maps to historical kid `hs-2026-04` automatically.
- **PR #65** `fix/login-edge-cases-2026-05-04` (`d224ad1`) — login edge cases
  #1, #3, #4, #5, #6, #9 from the 2026-04-24 audit:
  - #1/#6 pre-flight enrollment check on `ExecuteAuthSessionService.startSession`.
  - #3/#9 new `DELETE /api/v1/auth/sessions/{sessionId}` (idempotent 204/404).
  - #4 `METHOD_ALREADY_USED` returns 409 (was 400).
  - #5 error responses carry `currentStep`, `totalSteps`, `expectedMethod(s)`,
    `completedMethods`, `nextAction`.
- **PR #66** `fix/devicecontroller-webauthn-service-boundary` (`e986609`) —
  `DeviceController` + `HardwareKeyAuthHandler` + `FingerprintAuthHandler` +
  `WebAuthnVerifySupport` now route credential writes through
  `WebAuthnCredentialService.{saveCredential,updateSignCount}`. New ArchUnit
  `WebAuthnRepoWriteBoundaryTest` blocks future regressions.
- **PR #67** `chore/security-userinfo-typecheck` (`2b49bd5`) — `/oauth2/userinfo`
  now requires `type=oauth2` claim, rejecting ID-token replay.
- **PR #68** `feat/audit-log-pg-partman-migration` (`d95425c`) — V57 pg_partman
  with monthly partitions, premake=12, retention 24 months, **fail-soft when
  extension missing** (`RAISE WARNING + RETURN`). New
  `V56__noop_reserved_for_refresh_token_plaintext_drop.sql` placeholder for chain
  contiguity. Testcontainers IT against `postgres:16-alpine`. Operator runbook at
  `/opt/projects/infra/RUNBOOK_AUDIT_LOG_PARTMAN.md`.
- **PR #69** `chore/test-f15-deterministic-clock` (`70036a5`) — F15: `Thread.sleep`
  eliminated from `JwtServiceTest` (negative-expiration mint + `jti` uniqueness).
- **PR #70** `fix/user-soft-delete-jpa-restriction` (`1e23ef0`) — `User` entity
  gets `@SQLDelete` (mirrors `softDelete()` domain method) + `@SQLRestriction
  ("deleted_at IS NULL")`. V53 BEFORE-DELETE trigger no longer 5xx's on
  `userRepository.delete()`. All 9 `findBy*` methods auto-filter the GDPR
  retention window. `findPurgeCandidates` switched to `nativeQuery=true` so
  `SoftDeletePurgeJob` can still see deleted rows. New
  `UserSoftDeleteAnnotationsTest` mirrors `TenantSoftDeleteAnnotationsTest`.
  Closes SENIOR_DB_REVIEW_2026-05-04 §P0-2 + §P0-3.
- **PR #71 (P0-PROD)** `fix/refresh-token-persistable-isnew` (`a77c844`) —
  `RefreshToken` now `implements Persistable<UUID>` with an explicit `isNew()`
  flag toggled in `@PrePersist`. Hibernate had been treating manually-assigned
  UUIDs as merge candidates and silently NOOP-ing the insert; this surfaced as
  6 `MFA_STEP_FAILED` audit-log rows for `ahabgu@gmail.com` between 06:34–06:38
  UTC on 2026-05-04. Rebuild required to take effect in prod.

### Operator notes (2026-05-04 wave)

- PRs #63–#71 shipped. The 2026-05-04 rebuild referenced here has since completed
  (see the 2026-05-11 section above for current prod state).
- Senior DB review (`SENIOR_DB_REVIEW_2026-05-04.md`) Appendix C lists 7 prod
  queries that need Hetzner SSH to answer.

### Docs — 2026-04-26 (iOS / macOS scope dropped)
- Forward-looking "Sign in with Apple" social auth dropped from `README.md` Future section. iOS / iPadOS / macOS permanently out of scope — Sign in with Apple requires Apple Developer Program enrollment, and no Apple hardware/account is available. Google social auth remains in scope. macOS dev-environment Redis install instructions are unaffected (developer environment guidance, not product scope).

### Changed
- **Auth flows: any AuthMethod can be step[0].** Removed the hardcoded
  `PASSWORD_MANDATORY_OPERATIONS = {APP_LOGIN, API_ACCESS}` rule from
  `ManageAuthFlowService` and `ExecuteAuthSessionService`. Tenants can now
  configure any `AuthMethodType` as the first step of any operation type
  (e.g. a passwordless `FACE -> TOTP` APP_LOGIN flow). Structural validation
  is retained: a flow must have ≥1 step, exactly one step with
  `stepOrder == 1`, a non-null `AuthMethod` on that step, and unique
  `stepOrder` values. **Backward-compat note:** existing tenants are
  unaffected because the V29 seed still provisions `PASSWORD`-first flows.
  The legacy `/auth/login` endpoint continues to enforce PASSWORD-first
  internally (it is a password-specific endpoint by design); flexible flows
  must be consumed via `/auth/sessions/start` + `/auth/sessions/{id}/steps/{n}`.
  Files: `application/service/ExecuteAuthSessionService.java`,
  `application/service/ManageAuthFlowService.java` and matching unit tests.

### Security
- **BE-H1 — JWT signing: dual-algorithm coexistence (HS512 + RS256).**
  OIDC best practice is asymmetric (RS256) so relying parties can verify ID
  tokens offline via JWKS without sharing the HS512 secret. This change ships
  the RS256 key infrastructure alongside the legacy HS512 secret:
  - New `RsaKeyProvider` loads an RSA 2048 key pair from
    `JWT_RSA_PRIVATE_KEY_PEM` / `JWT_RSA_PUBLIC_KEY_PEM` (fail-fast in prod;
    auto-generates + logs the PEMs once in dev/test profile).
  - `JwtService` now attaches a `kid` header on every mint (`hs-2026-04` for
    HS512, `rs-2026-04` for RS256) and uses a `keyLocator` to verify by kid.
    Legacy tokens without a kid continue to validate against HS512 for
    backward compatibility. Unknown kids are rejected with a SignatureException.
  - Sign-time algorithm is selected by `fivucsas.jwt.default-algo`
    (default `HS512` — **intentionally unchanged** during the coexistence
    window; flip to `RS256` after a couple of days of soak via
    `JWT_DEFAULT_ALGO=RS256`).
  - `/.well-known/jwks.json` now publishes the RSA public key
    (kty=RSA, alg=RS256, kid, n, e). HS512 never goes in JWKS by definition.
  - `/.well-known/openid-configuration` advertises both algs in
    `id_token_signing_alg_values_supported`.
  - Config: new `fivucsas.jwt.*` block in `application.yml`,
    new `JWT_DEFAULT_ALGO` / `JWT_RSA_KID` / `JWT_RSA_{PRIVATE,PUBLIC}_KEY_PEM`
    entries in `.env.example` with an `openssl genrsa -out jwt_rs256.pem 2048`
    generator hint.
  - Tests: 7 new (`JwtDualAlgoTest` ×5, `OpenIDConfigControllerTest` ×2);
    existing `JwtServiceTest` (16) rewired for the new 2-arg constructor.
  Files: `security/RsaKeyProvider.java` (new), `security/JwtService.java`,
  `controller/OpenIDConfigController.java`, `resources/application.yml`,
  `.env.example`.
- **BE-H3 — TOTP shared secrets encrypted at rest (AES-GCM-256).**
  `users.two_factor_secret` previously stored plaintext; now encrypted via new
  `TotpSecretCipher` (KEK from `FIVUCSAS_TOTP_ENC_KEY`, base64 32 bytes) and
  written in format `enc:v1:<base64(iv||ct||tag)>`. Service refuses to boot
  when the KEK is missing/malformed — no silent plaintext fallback. All read
  sites (`AuthController.resolveTotpSecret`, `TotpAuthHandler.resolveTotpSecret`,
  `OtpController.getTotpStatus`) apply dual-read: legacy plaintext returned
  unchanged, `enc:v1:` values decrypted. Writes always encrypt. Redis cache
  continues to hold plaintext (ephemeral, not at-rest). Flyway V39 is a
  placeholder; companion `TotpSecretMigrator` CommandLineRunner (gated by
  `fivucsas.totp.migrate-on-boot=true`, default OFF) re-encrypts legacy rows
  during a maintenance window. `.env.example` documents `openssl rand -base64
  32` generation. AUDIT_2026-04-19.

### Added
- **IN-H5 — `audit_logs` range-partitioned by `created_at` (monthly).**
  New Flyway migrations `V40__partition_audit_logs.sql` and
  `V41__audit_logs_partition_maintenance.sql` address AUDIT_2026-04-19 finding
  IN-H5 (unpartitioned audit_logs growing without bound). V40 renames the
  existing table to `audit_logs_legacy`, creates a new `audit_logs`
  partitioned by range on `created_at`, pre-creates monthly partitions
  2026-01..2026-06, and attaches the legacy table as a historical partition
  bounded by its `min(created_at)` and `2026-01-01`. V41 adds the
  `ensure_audit_logs_partition(target_month date)` helper for monthly cron.
  **Semantic change:** primary key becomes `(id, created_at)` — required by
  Postgres for partitioned tables; application treats `id` as the logical
  key so no code change needed. Views `v_recent_audit_logs`,
  `v_slow_operations`, `mv_audit_statistics`, and the V8 request-id trigger
  are recreated against the new root.

### Deploy checklist — V40/V41 (maintenance window required)
- Staging validation:
  1. `docker compose exec postgres psql -U $DB_USER $DB_NAME -c "SELECT COUNT(*) FROM audit_logs;"` (record row count).
  2. Run Flyway against staging DB with production-parity data.
  3. Verify: `\d+ audit_logs` shows `Partitioned table` and 7 partitions (6 monthly + `audit_logs_legacy`).
  4. Verify row count unchanged; sample `INSERT` into `audit_logs` lands in the correct monthly partition.
  5. Check RLS still blocks cross-tenant reads; `v_recent_audit_logs` returns rows.
- Production rollout:
  1. Schedule a maintenance window (RENAME takes ACCESS EXCLUSIVE — expect a brief write stall on audit writes).
  2. Deploy the identity-core-api container; Flyway will apply V40 + V41 on startup.
  3. Monitor logs for `RAISE NOTICE` outputs from the DO blocks.
  4. Add cron on the Postgres host:
     `0 3 25 * * psql "$PG_URL" -c "SELECT ensure_audit_logs_partition(date_trunc('month', now() + interval '2 months')::date);"`
- Rollback (pre-deploy only): delete V40/V41 files; post-deploy rollback requires detach + rename back (document only).

## [2026-04-19] Audit remediation

Targeted backend + infra fixes from the 2026-04-19 comprehensive audit
(`/opt/projects/fivucsas/docs/audits/AUDIT_2026-04-19.md` — Audit 1, Audit 5).
No Flyway migration, no secret rotation, no container restart.

### Fixed
- **BE-H2 — `GET /oauth2/authorize` (authenticated branch) hardening.**
  The GET branch minted codes with no PKCE enforcement for public clients, no
  `user.tenant == client.tenant` guard, and `codeChallengeMethod != S256` went
  unchallenged. Shared PKCE + tenant checks are now extracted into
  `OAuth2Controller.validateAuthorizeRequest()` and invoked from both the GET
  branch and `POST /authorize/complete`. Happy path for already-correct clients
  is unchanged. `OAuth2Controller.java`.
- **BE-M1 — OAuth2Service Redis auth-code metadata → JSON.** Payload switched
  from pipe-delimited to Jackson JSON. Read side prefers JSON, falls back to
  the legacy pipe split for in-flight codes and logs a one-shot warn. The pipe
  fallback is scheduled for removal after deploy + 15 min (AUTH_CODE_TTL 10m +
  5m margin) — TODO note dated 2026-04-19 in the file.
  `OAuth2Service.java:125-145`.
- **BE-M2 — confidential client hard-reject.** `exchangeCode` previously
  logged a warn and fell through to the public-client code path when a
  confidential client arrived without a `client_secret` and without a PKCE
  verifier. It now throws a new `OAuth2Exception(401, "invalid_client",
  "client_secret required for confidential client")`; the controller catch
  maps the status verbatim. `OAuth2Service.java:201-210`, new
  `domain/exception/OAuth2Exception.java`.
- **BE-M5 — refresh-token rotation no longer revokes all devices.**
  `RefreshTokenService.createRefreshToken` dropped the unconditional
  `revokeAllUserTokens` call. Rotation via `rotateRefreshToken` already
  revokes the specific token being replaced; other devices stay signed in.
  Invariant documented in the method body. `RefreshTokenService.java:28-48`.
- **IN-H2 — admin-whitelist attached.** Added a new file-based router
  `fivucsas-api-admin` in `/opt/projects/infra/traefik/config/dynamic.yml`
  that matches `api.fivucsas.com` + PathPrefix(`/swagger-ui`, `/v3/api-docs`,
  `/actuator`) + Path(`/swagger-ui.html`), carrying
  `admin-whitelist@file,secure-headers@file,rate-limit@file` and routing to
  `identity-api@docker`. Traefik's longer-rule-wins precedence means the
  public docker-label router (Host only) still serves `/oauth2/**`,
  `/auth/**`, `/api/v1/**` unchanged. Traefik not reloaded per instructions.

### Added
- `com.fivucsas.identity.domain.exception.OAuth2Exception` — carries an
  `HttpStatus` + OAuth2 `error` code so the token endpoint can return 401
  `invalid_client` (vs. the old blanket 400).
- `OAuth2ControllerTest` — three new cases: public client without PKCE → 400,
  user-tenant ≠ client-tenant → 400, confidential client missing secret → 401.
- `RefreshTokenServiceTest` — new test class asserting `createRefreshToken`
  never calls `revokeAllUserTokens` (BE-M5 invariant).

### Verified
- `mvn -DskipTests clean compile` — BUILD SUCCESS (459 sources).
- `mvn test -Dtest='OAuth2ControllerTest,OAuth2ServiceTest,RefreshTokenServiceTest'`
  — 39 tests, 0 failures. `OAuth2ServiceTest` write-side assertions migrated
  from pipe-match to JSON-field-match; read-side legacy pipe tests still pass
  via the fallback.
- `python3 -c "import yaml; yaml.safe_load(open('dynamic.yml'))"` — YAML OK.

## [2026-04-18c] — OIDC ui_locales pass-through on hosted-login authorize

### Added
- **`OAuth2Controller.authorize` accepts `ui_locales`** — OIDC Core §3.1.2.1
  optional parameter is now parsed on `GET /oauth2/authorize` and, when
  `display=page`, forwarded via `buildHostedLoginUri` as a query param on the
  `302 Location` pointing at `verify.fivucsas.com/login`. Tenants calling
  `FivucsasAuth.loginRedirect({ locale: 'tr' })` now land on a Turkish hosted
  login page instead of the browser-auto-detected default. Space-separated
  BCP47 tag lists are passed through unmodified; the hosted page honours the
  first supported tag (currently `tr`, `en`).
- **`OAuth2ControllerTest.authorize_WhenDisplayPageWithUiLocales_ShouldForwardLocale`**
  — MockMvc assertion that `Location` header contains `ui_locales=tr` when the
  authorize request supplies it alongside `display=page`.

### Tests
- `mvn test`: 839 / 839 passing (was 838; +1 new locale-forwarding assertion).
  27 skips remain (integration tests gated on `RUN_INTEGRATION=true`).

## [2026-04-18b] — Test-source drift repair (38 red → 0; 838/838 pass)

### Fixed
Ubuntu-latest CI surfaced 38 failing tests today that the broken self-hosted
runner had been silently skipping for weeks. Root cause: tests lagged behind
25+ legit source changes (constructor growth, RFC-8176 `amr` claim, Redis+DB
TOTP durability, NFC repository lookup, hosted-login controller bulk-up).
No real product bugs uncovered; no tests weakened, no `@Disabled` shortcuts.

Test files realigned:
- `controller/AuthControllerTest` — `UserRepository` JPA→domain-port import;
  +13 `@MockBean`s for the controller's grown 25-dependency constructor
  (`EnrollmentHealthService`, `NfcCardRepositoryPort`, `QrCodeService`,
  `WebAuthnCredentialRepositoryPort`, `AuditLogPort`, `AuthFlowRepositoryPort`,
  `TotpService`, `BiometricServicePort`, `WebAuthnService`,
  `MfaSessionRepository`, `TokenGenerationPort`, `RefreshTokenService`,
  `UserEnrollmentRepository`). Corrected register status 201, logout 204.
- `controller/EnrollmentControllerTest` — `+@MockBean EnrollmentHealthService`.
- `controller/OtpControllerTest` — `UserRepository` JPA→domain-port import.
- `controller/TotpControllerTest` — same import fix; stubbed new DB-persist
  path in `shouldVerifySetup`.
- `controller/UserEnrollmentFlowControllerTest` — rewrote `VerifyLiveness`
  test to match current local frame validation (controller no longer calls
  `biometricService.verifyLivenessPuzzle`).
- `application/service/AuthenticateUserServiceTest` — +4 mocks; switched
  stubs to 2-arg `generateAccessToken(email, amr)` form (RFC 8176).
- `application/service/GetCurrentUserServiceTest` — `+TenantRepository` mock.
- `application/service/ManageEnrollmentServiceTest` — +`NfcCardRepositoryPort`
  + `WebAuthnCredentialRepositoryPort` mocks; re-enroll test switched to
  PASSWORD (TOTP is not in `AUTO_COMPLETE_TYPES`).
- `application/service/handler/NfcDocumentAuthHandlerTest` —
  `+NfcCardRepositoryPort` mock; assertions aligned with real source strings
  (old "not yet available" / "NFC hardware" stubs replaced).
- `application/service/handler/TotpAuthHandlerTest` — `+UserRepository` mock
  for new Redis-miss→DB fallback in `resolveTotpSecret`.

Result: `mvn test` → `Tests run: 838, Failures: 0, Errors: 0, Skipped: 27`
(27 skips are Testcontainers integration tests gated on `RUN_INTEGRATION=true`).

## [2026-04-18] — V37 index reaffirmation + V38 SPA public client fix + CI split

### Changed
- **CI workflow (`.github/workflows/ci.yml`)** — split into two jobs:
  1. `test` (unit) on `runs-on: ubuntu-latest` runs `mvn -B -ntp test` against
     pure unit tests — no Docker, no Testcontainers. Fast, reliable on
     GitHub-hosted runners.
  2. `integration-tests` on `runs-on: [self-hosted, linux, x64]`
     (`hetzner-cx43`) runs `mvn -B -ntp -Dtest='*IntegrationTest' verify` with
     `RUN_INTEGRATION=true` so Testcontainers can reach the real Docker
     daemon. Depends on `test` via `needs: test` (sequential).
  - Rationale: `UserApiIntegrationTest`, `AuthenticationFlowIntegrationTest`,
    and `OAuth2PublicEndpointsSecurityIntegrationTest` are flaky on
    `ubuntu-latest` because Testcontainers cannot always reach the Docker
    daemon on GitHub-hosted runners. Gating via
    `@EnabledIfEnvironmentVariable(named = "RUN_INTEGRATION", matches = "true")`
    makes them opt-in; the self-hosted runner (which has Docker locally
    installed) sets the env and runs them.
- **Integration test classes** — added
  `@EnabledIfEnvironmentVariable(named = "RUN_INTEGRATION", matches = "true")`
  (import `org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable`) on
  the three `@Testcontainers` classes under `src/test/java/.../integration/`.
  When `RUN_INTEGRATION` is unset or not `"true"` (as on `ubuntu-latest`),
  JUnit Jupiter skips the entire class — no container startup attempt, no
  flake. Pure unit tests (e.g. `OAuth2ClientTest` under `entity/`) are
  unaffected and continue to run on both runners.
- **Maven parallelism** — `mvn -B -ntp -T 2C test` (2 threads per CPU core)
  on the unit-test job. Roughly halves wall-clock on the ubuntu-latest
  runner for a 633-test suite without affecting correctness since Surefire
  per-module parallelism is safe for our pure unit tests. Phase E3 from the
  2026-04-18 roadmap.

### Added
- **Flyway V37** (`V37__oauth2_clients_tenant_id_index.sql`) — idempotent
  `CREATE INDEX IF NOT EXISTS idx_oauth2_clients_tenant_id ON oauth2_clients(tenant_id)`.
  Addresses the sequential-scan finding from the 2026-04-16 five-agent audit on
  the `/api/v1/oauth2/authorize` hot path, where `client_id -> tenant_id`
  resolution was the critical lookup.
- Note: V24 already declares the same index; V37 is a safety net for
  environments where the V24 build never succeeded or was dropped manually.
  Running V37 on a healthy DB is a no-op (no table lock, no rewrite).
- **Flyway V38** (`V38__oauth2_web_dashboard_public.sql`) — flips
  `fivucsas-web-dashboard` to `confidential = false`. The web dashboard is a
  React SPA at `app.fivucsas.com` running in browser context and therefore
  cannot hold a client secret (RFC 6749 §2.1, RFC 8252 §8.4). V24 seeded it as
  `confidential = true` with a bcrypt-hashed secret; `OAuth2Service.exchangeCode`
  already accepts PKCE S256 in lieu of secret on the token endpoint so
  end-to-end auth continued to work, but the flag was incorrect. PKCE S256 is
  already mandatory for this client — no new verifier enforcement needed, only
  the metadata flag is being corrected. No code or entity changes required
  (`confidential` already exists on `OAuth2Client.java` from V34).

## [2026-04-16c] — Filtered public Swagger UI

### Added
- **Swagger UI at `/swagger-ui.html`** — public developer docs exposed
  unconditionally so third-party integrators (tenants using the hosted-login
  or OAuth2 flows) can explore the API. Matches the GitHub/Twilio/Stripe
  pattern where documentation is a first-class public surface.

### Changed
- **`SecurityConfig.java`** — swagger/openapi paths changed from
  `exposeDocs && !isProductionProfile()` gate to unconditional `.permitAll()`.
  H2 console stays gated (never public).
- **`application-prod.yml`** — enabled `springdoc.api-docs` + `swagger-ui`
  in prod profile (previously `enabled: false`). Added `paths-to-exclude` to
  hide admin surfaces:
  - `/api/v1/admin/**`, `/api/v1/tenants/**`, `/api/v1/users/**`,
    `/api/v1/roles/**`, `/api/v1/audit-logs/**`,
    `/api/v1/oauth2/clients/**`, `/actuator/**`
- **`SecurityHeadersConfig.java`** — emit a dedicated CSP for swagger paths
  (`default-src 'self'` + inline styles/scripts + `data:` fonts) so the UI
  renders. Non-swagger responses keep `default-src 'none'; frame-ancestors 'none'`.

### Security notes
- Only public developer endpoints visible: `/api/v1/auth/**`, `/api/v1/oauth2/**`
  (flows, not admin), `/.well-known/**`, `/api/v1/verification/**`,
  `/api/v1/biometric/**`, `/api/v1/nfc/**`, `/api/v1/otp/**`, `/api/v1/qr/**`,
  `/api/v1/step-up/**`, `/api/v1/webauthn/**`, `/api/v1/devices/**`,
  `/api/v1/enrollments/**`, `/api/v1/auth-methods/**`, `/api/v1/me`.
- 114 paths exposed, 0 admin endpoints leaked (verified via
  `curl https://api.fivucsas.com/api-docs | jq '.paths | keys'`).
- Authentication enforcement is unchanged — Swagger only documents the
  contract; it does not bypass per-endpoint auth/rbac.

## [2026-04-16b] — GDPR Art. 17 + Art. 20 compliance (data export + soft-delete purge)

Closes the P0 compliance gap flagged in the 2026-04-16 audit. No Flyway migration
required — the `users.deleted_at` column already exists from V2; this change only
maps it onto the `User` entity and adds the job + endpoints that consume it.

### Added
- **`GET /api/v1/users/{id}/export`** — GDPR Art. 20 portability. Returns a JSON
  bundle (`Content-Disposition: attachment`) containing user profile, enrollments,
  auth-flows, user-scoped audit logs (capped at 10 000 entries),
  verification sessions, OAuth2 clients (tenant admins only), and biometric
  enrollment metadata. **Excludes** password hashes, MFA secrets, session tokens,
  and raw biometric embeddings — embeddings live in the separate `biometric_db`
  and are never returned to clients (matches Auth0 / Okta precedent).
  (`UserDataExportController.java`, `UserDataExportService.java`,
  `UserDataExportUseCase.java`)
- **Rate limit** on data export — 1 request per hour per user via
  `RateLimitService.allowDataExport(userId)`, returns `429` with `Retry-After`
  header (RFC 6585). Checked **before** authorization to avoid ID enumeration
  via 403-vs-429 timing.
- **`USER_DATA_EXPORTED` audit event** emitted on every successful export with
  caller ID, IP, and target user ID.
- **`SoftDeletePurgeJob`** — GDPR Art. 17 / KVKK right-to-erasure. Daily
  `@Scheduled(cron = "0 30 3 * * *")` permanently purges users with
  `deleted_at < NOW() - 30 days`. Batched (100/tx) with
  `REQUIRES_NEW` propagation so a single bad row doesn't poison the run.
  Emits `USER_HARD_PURGED` per deletion. `audit_logs.user_id` is set to `NULL`
  via the V5 FK (history survives purge for SOC2 / ISO 27001 / KVKK 7-year
  retention).
- **Feature flag** `app.purge.softDelete.enabled` (default **false**). Flip per
  environment only after validating via dry-run.
- **`DELETE /api/v1/admin/purge/dry-run`** — super-admin endpoint returning
  cutoff timestamp, candidate count, and candidate IDs without mutating rows.
  Works regardless of the feature flag. Guarded by `@rbac.isSuperAdmin()`.
  (`PurgeAdminController.java`)
- **`RbacAuthorizationService.isSuperAdmin()`** — named alias for `isRoot()` so
  `@PreAuthorize` expressions read correctly at call sites.
- **`User.softDelete()` + `User.isSoftDeleted()`** — explicit soft-delete
  behavior on the entity; sets `deletedAt`, flips `status` to `INACTIVE`,
  clears `isActive`.
- **`UserRepository.findPurgeCandidates(cutoff, pageable)`** — JPQL query
  scoped to `deletedAt IS NOT NULL AND deletedAt < :cutoff`.
- **14 unit tests** covering export (self-access, tenant-admin delegation,
  cross-user denial, not-found, sensitive-field exclusion, unauthenticated,
  rate-limit) and purge (feature flag off/on, short-batch termination,
  audit emission, dry-run without mutation).

### Safety notes (operators)
- Purge job is **off by default**. Run dry-run in each environment and verify
  `candidateCount` / `candidateIds` match expectations **before** setting
  `APP_PURGE_SOFT_DELETE_ENABLED=true`.
- Purge is irreversible. The 30-day window starts from `deleted_at`, not from
  account creation.
- Audit-log history persists per regulatory retention — do not rely on purge
  to remove user references from audit trails.

## [2026-04-16] — PR-1 Hosted-first V1 + PR-1 review blockers

### Added
- **OAuth2 hosted-login** — `OAuth2Controller.authorize` `display=page` branch → 302 to `verify.fivucsas.com/login`; `POST /oauth2/authorize/complete` mints authorization code after MFA; `GET /oauth2/clients/{clientId}/public` returns branding metadata (OAuth2Controller.java +209 lines)
- **B1 permitAll** — `/oauth2/authorize/complete` + `/oauth2/clients/*/public` added to SecurityConfig permitAll chain; new `OAuth2PublicEndpointsSecurityIntegrationTest` hits the real SecurityFilterChain (NOT `addFilters=false`) to catch the anonymous-auth regression unit tests missed (SecurityConfig.java)
- **V34** Flyway migration — `oauth2_clients.confidential` boolean column for public-vs-confidential client distinction
- **V35** Flyway migration — `mfa_sessions.consumed_at` TIMESTAMP + `MfaSession.consume()` method for atomic code-mint replay guard (B4)
- **V36** Flyway migration — `mfa_sessions.client_id` column; enforced at `/authorize/complete` to block cross-client code replay within the same tenant (B2)
- **RFC 8252 loopback** — `OAuth2Client.matchesLoopbackRegistration()`: IPv4 `127.0.0.1` only (no `localhost`, no IPv6 `::1`), rejects any incoming query string, fragment tolerated (B5)
- **PKCE S256 enforcement** — `/authorize/complete` mandates `codeChallenge` + `codeChallengeMethod=S256` when `OAuth2Client.confidential == false`; rejects `plain` (B3)
- **Jackson redirect URI parsing** — `OAuth2Client.splitRegisteredRedirectUris()` uses `ObjectMapper.readValue(json, new TypeReference<List<String>>(){})` with malformed-JSON single-URI fallback; URIs with commas no longer corrupt allowlist (B6)
- **OAuth2ControllerTest** — 199 LOC covering new endpoints
- **OAuth2ClientTest** — 169 LOC covering exact-match + loopback-match including anyIncomingQueryIsRejected, fragmentIsTolerated, ipv6LoopbackRejected, variousPortsAccepted (13 tests)

### Fixed
- **Atomic code-mint** — `/authorize/complete` wraps code-mint + session-consume in `@Transactional`; `consumed_at` set BEFORE mint so retries fail fast (B4)
- **Tenant-mismatch status code** — `/oauth2/authorize/complete` returns 400 `invalid_request` instead of 403 per RFC 6749 §5.2 (no policy leak to unauthenticated callers)
- **Rate-limit `Retry-After`** — `/authorize/complete` and `/auth/login` 429 responses include `Retry-After` header so well-behaved clients back off (RateLimitInterceptor.java)
- **completedMethods derivation** — `AuthenticateUserService` derives from `MfaSession.getCompletedMethods()` instead of hardcoded `[PASSWORD]`; supports tenants whose first step isn't password
- **Cross-client replay** — MFA session bound to originating `client_id` at creation; `/authorize/complete` rejects session if `clientId` mismatches (B2)

### Changed
- **OAuth2Controller.authorize** — dropped redundant `isHtmlAccept` branch now that SDK always sets `display=page` explicitly

### Commits (preserved via merge-commit strategy on PR #16)
- `86ed1bf` permitAll hosted-login OAuth2 endpoints (B1)
- `ad293ce` Jackson redirect_uris parser (B6)
- `76d3b8c` PKCE S256 mandated for public clients (B3)
- `d840b8e` atomic MFA session consumption V35 (B4)
- `1f7993b` / `ae1bb7f` loopback hardening (B5 + IPv4/query tightening)
- `9d97e40` client_id bound to MfaSession V36 (B2)
- `5c9ed62` 403 → 400 on tenant mismatch
- `5daff87` drop isHtmlAccept branch
- `db5da7f` Retry-After on 429
- `aea7a9a` derive completedMethods from MfaSession
- Merged to main in `8059ca9` (fast-forward)

## [2026-04-15]

### Added
- **Rate limit** on `/auth/mfa/qr-generate` — defends against broken clients looping on QR generation. Uses biometric bucket (20/min per IP). Sends `Retry-After` header so the widget can surface a friendly countdown instead of re-firing. (RateLimitInterceptor.java)

## [2026-03-07] — Initial audit and documentation

### Added
- CLAUDE.md with project context, known issues, and auth handler status
- ROADMAP.md with phased integration plan
- AUTH method integration gap analysis in TODO.md (8 new items: AUTH-1 through AUTH-8)

### Documented
- Auth handler status matrix: 7/10 methods working, 3 broken at runtime
- NfcDocumentAuthHandler always returns failure (hardcoded stub)
- FingerprintAuthHandler/VoiceAuthHandler fail due to biometric-processor stubs
- WebAuthnController registration endpoints ready but no frontend enrollment UI
- TotpController/QrCodeController not connected to frontend components
- BiometricServicePort cross-service integration gaps

### Previous
- Cross-module integration audit (March 2026): 41 issues identified
- Previous audit (Feb 2026): 74/100 readiness score, 3 critical issues

## [2026-04-15b] — MFA reuse check fix

### Fixed
- **TOTP + EMAIL_OTP collision**: reuse check compared AMR values, but both TOTP and EMAIL_OTP map to RFC 8176 `"otp"`. After TOTP completed, subsequent EMAIL_OTP returned 400 "METHOD_ALREADY_USED". Now reuse is tracked by `AuthMethodType.name()` (e.g. "TOTP", "EMAIL_OTP") and AMR values are mapped at JWT issuance. (AuthController.java, AuthenticateUserService.java)
