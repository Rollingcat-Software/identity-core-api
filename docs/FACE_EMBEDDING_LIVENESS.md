# Face embedding liveness rule (gap Ü2)

## Problem

With `app.auth.client-side-embedding` on, the browser computes the Facenet512
embedding and sends only the 512 floats. The biometric processor can match an
embedding, but it cannot run presentation-attack detection (PAD) on it, because
there is no frame. Before this rule, an embedding FACE factor was accepted with no
liveness evidence at all. The comments said it "MUST be paired" with a liveness
factor, but nothing enforced that.

## Rule

The only liveness evidence accepted for an embedding is a **PUZZLE completed
earlier in the same MFA session whose attested identity binding ran and passed, on
exactly this embedding**:

1. `session.getCompletedMethods()` contains `PUZZLE`, and
2. that PUZZLE ran its identity binding (`puzzleConfig.alsoMatchFaceIdentity` on and
   the client-side-embedding policy on), the binding was **attested**
   (`app.auth.attested-binding` on for the tenant, `docs/ATTESTED_PUZZLE_BINDING.md`),
   and the match passed. Only then does
   `PuzzleVerifyMfaStepHandler` store the SHA-256 of the embedding it matched on the
   MFA session (`mfa_sessions.liveness_embedding_sha256`, migration V88; the
   embedding itself is never stored), and
3. the FACE step sends the same vector: its digest (`LivenessEmbeddingDigest`, over the
   IEEE-754 bits of every value, constant-time compare) equals the stored one.

Why all three: a PUZZLE without binding proves only that *some* live person solved it,
not whose face it was. Without the digest, an attacker who holds the earlier factors
could solve the PUZZLE with their own live face and then send the victim's embedding
(computed from a photo, with a modified client) on the FACE step. Each failed condition
gives a reason that goes into the audit row: `NO_PUZZLE`, `PUZZLE_NOT_BOUND`,
`EMBEDDING_MISMATCH`. All three count as unpaired.

Why attested only: the non-attested v2 binding check compares client data with client
data (the binding frame the client declares against the trace the client sent). It
does not tie the matched embedding to the live capture, so a modified client can solve
the PUZZLE with its own live face and send a photo-derived embedding as `embedding`; the
identity match on that vector passes. Pinning there would let the FACE step send the
same vector and be labelled liveness-backed. Only the attested path, where the device
key signs the embedding together with the trace bio scored, pins the digest. A
non-attested bound PUZZLE therefore gives `PUZZLE_NOT_BOUND`. Attested binding is
default OFF, so until a tenant turns it on every embedding FACE step is unpaired.

A PUZZLE completed *after* FACE does not count. That is a deliberate trade-off, and no
production flow has that order today.

**Client impact:** today's web-app computes a fresh embedding for the FACE step, so it
does not send the PUZZLE's vector again. Under ENFORCE a PUZZLE-then-FACE login is
therefore unpaired (`EMBEDDING_MISMATCH`) and takes the image path through the
`FACE_IMAGE_REQUIRED` re-send. It still works, but the frame reaches the server. Keeping
the image on the device in that flow needs the client to reuse the PUZZLE's embedding
for the FACE step.

`FaceEmbeddingLivenessPolicy` decides what happens to an unpaired embedding. It
decides before any matching, so the response never reveals whether the face would
have matched.

| Mode | Paired | Login (`FaceVerifyMfaStepHandler`) |
|---|---|---|
| OFF | any | Same as before the rule, no extra logging |
| AUDIT (default) | yes | Unchanged, plus the audit event `FACE_EMBEDDING_PAIRED` |
| AUDIT | no | Unchanged, plus a WARN log and the audit event `FACE_EMBEDDING_UNPAIRED` |
| ENFORCE | yes | Unchanged (embedding path), audit event `FACE_EMBEDDING_PAIRED` |
| ENFORCE | no, `image` in the payload | Image path (bio passive PAD), audit event `FACE_EMBEDDING_REROUTED_TO_IMAGE` |
| ENFORCE | no, no image | Non-terminal challenge (see below), audit event `FACE_IMAGE_REQUIRED` |

**Pictures.** A picture that is sent as such is checked by the biometric processor in every
mode and recorded as `FACE_IMAGE_CHECKED` (AUDIT and ENFORCE). Under ENFORCE a match alone is
not enough: the processor must state that it looked for a live person
(`"liveness": {"checked": true, "is_live": true}` in the `/verify` answer). An older processor,
or one that runs without its anti-spoof model, therefore refuses people instead of letting them in.

**Every door.** `FaceSampleCheck` is the only place where a face sample is checked for a
sign-in. `POST /auth/mfa/step`, `POST /auth/sessions/{id}/steps/{n}` and
`POST /auth/2fa/verify-method` all go through it, so all three obey the mode and are recorded.

Challenge body (HTTP 200, returned through the orchestrator's existing passthrough):

```json
{"status":"FACE_IMAGE_REQUIRED","method":"FACE","requiredInput":"image",
 "currentStep":2,"totalSteps":2,
 "message":"This sign-in needs a photo from your camera, to check that a live person is there. Look at the camera and try again."}
```

What the challenge does and does not touch:

- It records no failed-attempt strike.
- It adds no completed method, so the image re-send does not trip `METHOD_ALREADY_USED` and `amr` is unchanged.
- It does not advance the step and does not slide the session TTL.
- The per-IP and endpoint rate limits still apply.

These parts are unchanged:

- Only bio's `verified` field accepts, and a refusal code always refuses (`FaceVerdict`).
- A malformed embedding still falls through to the image path.
- `completeMfa`.

**Enrollment** (`EnrollBiometricService`, behind
`POST /api/v1/biometric/enroll-embedding/{userId}`):

- **AUDIT:** the enrollment is accepted and audited as `FACE_EMBEDDING_ENROLL_UNPAIRED`.
- **ENFORCE:** a self-service embedding enrollment gets 409, with
  `code`, `error` and `errorCode` all set to `FACE_IMAGE_REQUIRED`. The client then enrolls
  with an image through the multipart `/enroll`. An administrator enrolling another
  user is still allowed, and the enrollment is audited as
  `FACE_EMBEDDING_ENROLL_ON_BEHALF`. "Administrator" means all of: the caller is not
  the subject, holds `biometric:enroll`, is TENANT_ADMIN or ROOT, and
  `RbacAuthorizationService.canManageUser(subject)` is true (ROOT, or the same tenant
  with a higher user type). The permission alone is not enough: the seeded USER role
  (V3) and TENANT_EDITOR (V10) carry `biometric:enroll`, and the endpoint's
  `@PreAuthorize` has no tenant scope.
- **Which tenant decides the mode:** the authenticated principal's tenant, never the
  `tenant_id` in the request body. The body value is only the bio scoping hint and is
  client-controlled, so a self-service user of a canary-ENFORCE tenant could otherwise
  name another tenant (or a non-UUID string) and fall back to the global AUDIT. The
  controller passes the principal's tenant as `EnrollBiometricCommand.livenessTenantId`.
  Login already uses the server-side `MfaSession.tenantId`.

## What a person is told

| Case | Answer | Text |
|---|---|---|
| No proof, a picture can help | `status: FACE_IMAGE_REQUIRED` | asks for a photo from the camera |
| The picture did not prove a live person | `status: FAILED`, `errorCode: FACE_LIVENESS_NOT_PROVEN` | even light, look at the camera, hold still, no photo of a photo, or another method |
| The check gave no answer (processor down, no face found) | `status: FAILED`, `errorCode: FACE_CHECK_INCOMPLETE` | whole face visible, try again in a moment, or another method |
| The face is not the enrolled one | `status: FAILED`, no `errorCode` | stays generic on purpose |

The texts live in `MfaFailureNotice`; `errorCode` is for the client's own translation. The
processor looks for a live person before it compares faces, so the second row says nothing
about a match.

## Measuring

In AUDIT and in ENFORCE every decision writes **one** row to `audit_logs`, after the outcome
is known. The action is the event name above; the metadata is
(`FaceLivenessDecision`, one definition for writer and reader):

| Key | Values |
|---|---|
| `flow` | `SIGN_IN`, `ENROLLMENT` |
| `mode` | `AUDIT`, `ENFORCE` |
| `evidence` | `ATTESTED_PUZZLE`, `PHOTO_CHECK`, `NONE` |
| `outcome` | `ACCEPTED`, `NOT_MATCHED`, `LIVENESS_REFUSED`, `IMAGE_REQUESTED`, `UNAVAILABLE`, `NO_VERDICT` |
| `client` | `BROWSER`, `APP`, `UNKNOWN` (from the user agent) |
| `pairing`, `step`, `tenantId` | why an embedding has no proof, position in the sign-in, the tenant that decided |

A row never holds a picture, an embedding, a score or a distance. OFF records nothing. If
the audit write fails, the sign-in does not change. Rows live as long as every audit row.

**The report** (platform administrators see every tenant or the one in `X-Tenant-ID`; a
tenant administrator only the own tenant):

```bash
# JSON: GET /api/v1/admin/face-liveness/report          CSV for a spreadsheet:
curl -H "Authorization: Bearer $TOKEN" \
  "$API/api/v1/admin/face-liveness/report.csv?days=28&zone=Europe/Istanbul" -o face-liveness.csv
```

One `all` line and one line per day for each tenant. Counts only, never a person. Read it like this:

| Question | Column |
|---|---|
| How many sign-in checks, how many let through? | `checks`, `accepted` |
| How many were let through without a proof? | `acceptedWithoutProof` |
| **How many real people would enforcing have stopped until a picture was checked?** | `usersWithoutProof` |
| **How many of them use an app that may not be able to send that picture?** They could be locked out. | `usersWithoutProofOnApps` |
| Does the processor vouch for its picture check? Must be 0. | `picturesWithoutProof` |
| How many were strangers, not live, or got no answer? | `notMatched`, `livenessRefused`, `unavailable` |
| Enforced: how many people were asked for a picture, and how many of them did not get in? | `usersAskedForPicture`, `usersNotSignedIn` |
| Rows from before this measurement existed | `withoutOutcome` (in no other number) |

A person counts once per line, so the days do not add up to the `all` line. AUDIT cannot
tell how many people would *fail* the picture check, because they never sent a picture; the
first enforced tenant answers that (`usersNotSignedIn`).

## When to enforce, and when to go back

The report applies these rules itself (`FaceLivenessReadiness` is the definition) and gives
an `advice` with `reasons`. It never switches anything; a person changes the configuration.

**Enforce a tenant** when the advice is `READY_TO_ENFORCE`. All of these hold:

| Rule | Reason shown when it does not hold |
|---|---|
| measured for at least 14 days | `TOO_FEW_DAYS` |
| at least 30 accepted face sign-ins in the period | `TOO_FEW_SIGN_INS` |
| nobody signs in without a proof from an app or an unknown client | `APPS_WITHOUT_PROOF` |
| every accepted picture carries the processor's statement | `PICTURE_CHECK_NOT_STATED` |
| at most 2 % of the checks got no answer from the processor | `PROCESSOR_UNRELIABLE` |
| it is not a tenant of the authors' trial, which enrolls from embeddings only | `AUTHOR_TRIAL_TENANT` |

Then:

1. Sign in once with a real browser on that tenant: FACE as a choice, password + face, and
   PUZZLE then FACE.
2. Add the tenant's UUID to `APP_AUTH_FACE_EMBEDDING_LIVENESS_ENFORCE_TENANTS` (comma-separated)
   and restart identity. Leave `APP_AUTH_FACE_EMBEDDING_LIVENESS_MODE=AUDIT`: a global `ENFORCE`
   also stops the authors' trial.
3. Read the report the next day, then weekly.

**Go back** when the advice is `GO_BACK_TO_AUDIT`: more than 5 % of the people asked for a
picture on a day did not get in that day (`PEOPLE_NOT_SIGNED_IN`), or more than 2 % of the
checks got no answer (`PROCESSOR_UNRELIABLE`). Go back at once, without waiting for the
report, when people call because they cannot sign in.

1. Remove the tenant's UUID from the list and restart identity. Measuring goes on.
2. In an emergency for every tenant: `APP_AUTH_FACE_EMBEDDING_LIVENESS_MODE=OFF` and restart.
   This ignores the list, and it also stops measuring.
3. Nobody has to enroll again; no data has to be undone.

## Configuration

| Property | Env | Default |
|---|---|---|
| `app.auth.face-embedding-liveness.mode` | `APP_AUTH_FACE_EMBEDDING_LIVENESS_MODE` | `AUDIT` |
| `app.auth.face-embedding-liveness.enforce-tenants` | `APP_AUTH_FACE_EMBEDDING_LIVENESS_ENFORCE_TENANTS` | empty |

- **Canary list:** comma-separated tenant UUIDs, parsed the same way as `ClientSideEmbeddingPolicy`.
  A listed tenant gets ENFORCE while the global mode is AUDIT. OFF is the full kill-switch
  and ignores the list. Invalid UUIDs are skipped with a warning.
- **Unknown mode values** parse to AUDIT. A typo cannot cause a lockout.
- **Compose:** the variable is forwarded in the `docker-compose.prod.yml` `environment:` block.

**Rollback:** see "When to enforce, and when to go back". The only persisted state is the
nullable `mfa_sessions.liveness_embedding_sha256` column (V88), which lives only as long as
the MFA session and needs no rollback.

## Rollout

1. **R1, done:** the rule with AUDIT (production behaviour unchanged).
2. **R2, done:** the web app re-sends the captured frame once on `FACE_IMAGE_REQUIRED` and
   falls back to image enrollment on a 409 from enroll-embedding.
3. **R3:** deploy the biometric processor with the `liveness` statement **before** this
   version of identity. The other order is safe (nobody is enforced yet) but every accepted
   picture is then counted in `picturesWithoutProof`.
4. **R4:** measure two weeks in AUDIT, then enforce tenant by tenant as described above.
   Any tenant served by a mobile client stays in AUDIT until that client answers
   `FACE_IMAGE_REQUIRED`. Not verified yet: whether the mobile clients do.

Record the p95 time of the picture path on the CPU-only processor with the first enforced tenant.

## Residual risks

- Passive PAD gives only medium assurance.
- The PUZZLE v2 binding frame is not tied to the live capture, except with Android attestation.
  The digest ties the FACE step to the vector the PUZZLE matched, but without attestation a
  modified client can still choose which vector it sends on the PUZZLE step itself.
- Templates already enrolled from embeddings stay unverified.
- MiniFASNet can false-reject on poor webcams.
- Under ENFORCE without PUZZLE, the server sees the face image again, so the "on-device"
  privacy property does not hold for those flows.
- The image path adds CPU load on bio.
