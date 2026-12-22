package com.fivucsas.identity.application.port.output;

import org.springframework.web.multipart.MultipartFile;

import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Output port for biometric service operations.
 *
 * This interface defines the contract for external biometric services.
 * The application layer defines what it needs, and the infrastructure
 * layer provides the implementation (FastAPI adapter).
 *
 * Following principles:
 * - Dependency Inversion: Application defines the port, infrastructure implements
 * - Interface Segregation: Only biometric-related operations
 * - Adapter Pattern: Abstracts external service details
 */
public interface BiometricServicePort {

    /**
     * Checks the health of the biometric processor service.
     *
     * @return Map containing health status data (status, version, model, detector)
     */
    Map<String, Object> checkHealth();

    /**
     * Enrolls a user's face with tenant scoping and optional client-side
     * pre-filter embedding telemetry (D2 log-only).
     *
     * <p>There is deliberately no overload without {@code tenantId} (issue #284):
     * a forgotten tenant stored the template tenant-less, invisible to the login
     * probe and to 1:N search. Callers pass the value from
     * {@code BiometricEnrollmentTenantResolver}.</p>
     *
     * @param userId the user ID
     * @param faceImage the face image file
     * @param tenantId the enrolled user's tenant, for pgvector tenant scoping on
     *                 the bio side; {@code null} only for a tenant-less user
     * @param clientEmbedding optional single 512-dim client embedding (JSON
     *                        array string). D2 architectural decision: log-only,
     *                        not used for auth.
     * @param clientEmbeddings optional array-of-arrays of client embeddings
     *                         (JSON string). Either field may be null/empty.
     * @return Map containing enrollment response data
     */
    default Map<String, Object> enrollFace(UUID userId,
                                           MultipartFile faceImage,
                                           String tenantId,
                                           String clientEmbedding,
                                           String clientEmbeddings) {
        return enrollFace(userId, faceImage, tenantId, clientEmbedding, clientEmbeddings, false);
    }

    /**
     * Enrolls a user's face, optionally as a "re-enroll &amp; optimize" — when
     * {@code optimize} is true and the user already has a stored template, the
     * biometric-processor FUSES this capture into the existing centroid instead
     * of a plain append/replace (improves robustness across captures). When
     * false, behaviour is identical to the legacy enroll. The flag is forwarded
     * to the bio {@code /enroll} endpoint as the {@code optimize} multipart
     * field; an older bio build that doesn't know the field simply ignores it
     * (graceful fallback to plain re-enroll).
     */
    Map<String, Object> enrollFace(UUID userId,
                                   MultipartFile faceImage,
                                   String tenantId,
                                   String clientEmbedding,
                                   String clientEmbeddings,
                                   boolean optimize);

    /**
     * Checks a user's face as an AUTHENTICATION FACTOR (login step, second factor).
     *
     * <p>Kept apart from the self-service check below: a login must not be refused
     * because other signed-in users' searches or checks fail or take long.</p>
     *
     * @param userId the user ID
     * @param faceImage the face image file to verify
     * @return Map containing verification response data; {@code error_code}
     *         {@link BiometricErrorCode#SERVICE_UNAVAILABLE} means nothing was judged
     */
    Map<String, Object> verifyFace(UUID userId, MultipartFile faceImage);

    /**
     * Self-service face check of a signed-in caller (REST {@code /biometric/verify}),
     * with tenant scoping and optional client-side pre-filter embedding telemetry
     * (D2 log-only). Never use it for a login step.
     */
    Map<String, Object> verifyFace(UUID userId,
                                   MultipartFile faceImage,
                                   String tenantId,
                                   String clientEmbedding,
                                   String clientEmbeddings);

    /**
     * Verifies a user's face from a CLIENT-SIDE precomputed embedding (512-dim
     * Facenet512 vector) instead of an image — sub-project A "world-ready" path,
     * where the embedding is computed in the browser so the raw face image never
     * leaves the device. Routes to the biometric-processor's
     * {@code POST /verify-embedding} endpoint.
     *
     * <p>Gated by {@code ClientSideEmbeddingPolicy} at the call site; the legacy
     * image {@link #verifyFace} path is unchanged. The embedding alone carries no
     * frame, so server-side liveness/anti-spoof cannot run on it — an embedding
     * FACE factor MUST be paired with a liveness factor (puzzle/passive) in the
     * auth flow (enforced by sub-projects B/C).
     *
     * @param tenantId  optional tenant identifier — for pgvector tenant scoping
     *                  on the bio side (null/blank → bio default tenant)
     * @param userId    the user ID to verify against
     * @param embedding the 512-dim client-side embedding (list of floats)
     * @return Map containing verification response data (e.g. {@code verified})
     */
    Map<String, Object> verifyEmbedding(String tenantId, UUID userId, List<Double> embedding);

    /**
     * Enrolls a user's face from a CLIENT-SIDE precomputed embedding (512-dim
     * Facenet512 vector) instead of an image — sub-project A path. Routes to the
     * biometric-processor's {@code POST /enroll-embedding} endpoint. Mirrors
     * {@link #enrollFace} but with the embedding already computed off-device.
     *
     * @param tenantId  optional tenant identifier — for pgvector tenant scoping
     *                  on the bio side (null/blank → bio default tenant)
     * @param userId    the user ID to enroll
     * @param embedding the 512-dim client-side embedding (list of floats)
     * @return Map containing enrollment response data (e.g. {@code success})
     */
    Map<String, Object> enrollEmbedding(String tenantId, UUID userId, List<Double> embedding);

    /**
     * Enrolls a user's voice in the biometric system.
     *
     * @param userId the user ID
     * @param voiceData the voice recording data (base64-encoded audio)
     * @return Map containing enrollment response data
     * @throws com.fivucsas.identity.domain.exception.BiometricEnrollmentException if enrollment fails
     */
    default Map<String, Object> enrollVoice(UUID userId, String voiceData) {
        return enrollVoice(userId, voiceData, false);
    }

    /**
     * Enrolls a user's voice, optionally as a "re-enroll &amp; optimize" — when
     * {@code optimize} is true and the user already has a voiceprint, the
     * biometric-processor FUSES this sample into the existing centroid. The flag
     * is forwarded to bio {@code /voice/enroll} as the {@code optimize} JSON
     * body field; an older bio build ignores it (graceful fallback).
     */
    Map<String, Object> enrollVoice(UUID userId, String voiceData, boolean optimize);

    /**
     * Checks a user's voice as an AUTHENTICATION FACTOR (login step, second factor).
     *
     * @param userId the user ID
     * @param voiceData the voice recording data (base64-encoded audio)
     * @return Map containing verification response data; {@code error_code}
     *         {@link BiometricErrorCode#SERVICE_UNAVAILABLE} means nothing was judged
     */
    Map<String, Object> verifyVoice(UUID userId, String voiceData);

    /**
     * Self-service voice check of a signed-in caller (REST {@code /biometric/voice/verify});
     * the same comparison as {@link #verifyVoice}, kept apart from the login checks.
     */
    Map<String, Object> checkOwnVoice(UUID userId, String voiceData);

    /**
     * Verifies a user's voice from a CLIENT-SIDE precomputed embedding (256-dim
     * Resemblyzer speaker vector) instead of audio — audit-H3 GPU-less path,
     * where the embedding is computed in the browser so the raw audio never
     * leaves the device. Routes to the biometric-processor's
     * {@code POST /voice/verify-embedding} endpoint.
     *
     * <p>Gated by {@code ClientSideVoiceEmbeddingPolicy} at the call site; the
     * legacy audio {@link #verifyVoice} path is unchanged. The embedding alone
     * carries no audio, so the server-side replay/liveness check cannot run on
     * it — an embedding VOICE factor MUST be paired with a liveness factor in the
     * auth flow.
     *
     * @param tenantId  optional tenant identifier (currently unused by the bio
     *                  voice routes, which are user-scoped; forwarded for parity
     *                  + forward-compat, null/blank omitted)
     * @param userId    the user ID to verify against
     * @param embedding the 256-dim client-side speaker embedding (list of floats)
     * @return Map containing verification response data (e.g. {@code verified})
     */
    Map<String, Object> verifyVoiceEmbedding(String tenantId, UUID userId, List<Double> embedding);

    /**
     * Enrolls a user's voice from a CLIENT-SIDE precomputed embedding (256-dim
     * Resemblyzer speaker vector) instead of audio — audit-H3 GPU-less path.
     * Routes to the biometric-processor's {@code POST /voice/enroll-embedding}
     * endpoint. Mirrors {@link #enrollVoice(UUID, String, boolean)} but with the
     * embedding already computed off-device.
     *
     * @param tenantId  optional tenant identifier (see {@link #verifyVoiceEmbedding})
     * @param userId    the user ID to enroll
     * @param embedding the 256-dim client-side speaker embedding (list of floats)
     * @param optimize  re-enroll &amp; optimize: fuse into the existing centroid
     * @return Map containing enrollment response data (e.g. {@code success})
     */
    Map<String, Object> enrollVoiceEmbedding(String tenantId, UUID userId, List<Double> embedding, boolean optimize);

    /**
     * Deletes a user's enrolled face biometric data.
     *
     * @param userId the user ID
     * @return Map containing deletion response data
     */
    Map<String, Object> deleteFace(UUID userId);

    /**
     * Deletes a user's enrolled voice biometric data.
     *
     * @param userId the user ID
     * @return Map containing deletion response data
     */
    Map<String, Object> deleteVoice(UUID userId);

    /**
     * Searches for a face in the enrolled database (1:N identification).
     *
     * @param faceImage the face image to search
     * @return Map containing search results with matched user IDs and distances
     */
    default Map<String, Object> searchFace(MultipartFile faceImage) {
        return searchFace(faceImage, null, null, null);
    }

    /**
     * Searches for a face with tenant scoping (required by bio side as of
     * 2026-04 — defense-in-depth tenant isolation) and optional client
     * embedding telemetry.
     */
    Map<String, Object> searchFace(MultipartFile faceImage,
                                   String tenantId,
                                   String clientEmbedding,
                                   String clientEmbeddings);

    /**
     * Multi-image face enrollment with tenant scoping and optional client
     * embedding telemetry (D2 log-only). No overload without {@code tenantId},
     * for the reason given on {@link #enrollFace(UUID, MultipartFile, String, String, String)}.
     */
    default Map<String, Object> enrollFaceMulti(UUID userId,
                                                List<MultipartFile> images,
                                                String tenantId,
                                                String clientEmbedding,
                                                String clientEmbeddings) {
        return enrollFaceMulti(userId, images, tenantId, clientEmbedding, clientEmbeddings, false);
    }

    /**
     * Multi-image face enrollment, optionally as a "re-enroll &amp; optimize".
     * When {@code optimize} is true and the user already has a template, the
     * fused batch is in turn fused into the existing centroid (forwarded to bio
     * {@code /enroll/multi} as the {@code optimize} multipart field). When
     * false, behaviour is identical to the legacy multi-enroll.
     */
    Map<String, Object> enrollFaceMulti(UUID userId,
                                        List<MultipartFile> images,
                                        String tenantId,
                                        String clientEmbedding,
                                        String clientEmbeddings,
                                        boolean optimize);

    Map<String, Object> searchVoice(String voiceData);

    /**
     * Returns whether the bio face store actually holds a FACE embedding for the
     * given user under the given tenant.
     *
     * <p>This is the authoritative "is there really an enrollment?" check against
     * the embedding store (a SEPARATE database owned by the biometric-processor),
     * as opposed to the denormalized {@code users.is_biometric_enrolled} boolean
     * in identity_core. It backs the enrollment-flag reconciler
     * ({@code BiometricEnrollmentReconciler}) that repairs users who have a real
     * embedding but a stale {@code false} flag (the "enrolled-but-412" class).</p>
     *
     * <p><b>Fail-CLOSED:</b> any transport error, unreachable service, or
     * malformed response returns {@code false} — the reconciler must never flip a
     * flag to {@code true} on the basis of an unconfirmed enrollment. A
     * confirmed-absent embedding also returns {@code false}.</p>
     *
     * @param userId   the user to check
     * @param tenantId the tenant the embedding is scoped to (the bio store is
     *                 tenant-scoped); when null/blank the bio side falls back to
     *                 its default tenant
     * @return {@code true} only when an embedding for {@code userId} is confirmed
     *         present in {@code tenantId}; {@code false} otherwise (incl. errors)
     */
    boolean hasEnrollment(UUID userId, String tenantId);

    /**
     * Probes whether the bio VOICE store actually holds a voiceprint for the
     * given user — the authoritative existence check used by
     * {@code EnrollmentHealthService} to stop FAKING VOICE/FACE as always-enrolled
     * (login triage F2/F7). Routes to bio {@code GET /voice/{userId}/exists},
     * which returns {@code {user_id, exists}} via a cheap {@code SELECT EXISTS(...)}
     * — no inference, no vector decrypt.
     *
     * <p><b>Tri-state by design.</b> A definitive 200 verdict returns
     * {@code TRUE}/{@code FALSE}. A transport error / unreachable service / 5xx /
     * malformed response returns {@code null} (= UNKNOWN), so the caller can
     * fail-OPEN on a bio OUTAGE (don't lock everyone out) while still honouring a
     * definitive {@code exists:false}. Voice verify is not tenant-scoped, so this
     * probe is by {@code userId} only.</p>
     *
     * @param userId the user to probe
     * @return {@code TRUE} if a voiceprint is confirmed present, {@code FALSE} if
     *         confirmed absent, {@code null} if the bio service could not give a
     *         definitive answer (outage/error)
     */
    Boolean voiceEnrollmentExists(UUID userId);

    /**
     * Probes whether the bio FACE store actually holds an embedding for the given
     * user under the given tenant — the authoritative existence check used by
     * {@code EnrollmentHealthService} (login triage F9 "fake-enrolled" trap).
     * Routes to bio {@code GET /face/{userId}/exists} (optional {@code ?tenant_id=}
     * for verify-path parity), which returns {@code {user_id, exists}} via a cheap
     * {@code SELECT EXISTS(...)}.
     *
     * <p><b>Tri-state by design</b> — same contract as
     * {@link #voiceEnrollmentExists}: {@code TRUE}/{@code FALSE} on a definitive
     * 200; {@code null} (UNKNOWN) on transport/5xx so the caller can fail-OPEN on
     * a bio outage. Distinct from {@link #hasEnrollment} (which is a fail-CLOSED
     * 1:N {@code /embeddings/export} listing for the flag reconciler); this is a
     * direct, fail-open-on-outage 1:1 existence probe for live login routing.</p>
     *
     * @param userId   the user to probe
     * @param tenantId the tenant the embedding is scoped to (null/blank → bio
     *                 default tenant)
     * @return {@code TRUE} if a face embedding is confirmed present, {@code FALSE}
     *         if confirmed absent, {@code null} if the bio service could not give a
     *         definitive answer (outage/error)
     */
    Boolean faceEnrollmentExists(UUID userId, String tenantId);

    /**
     * Verifies the passive-authentication (chip-authenticity) of an eMRTD
     * (electronic passport / TR e-ID) by validating the {@code EF.SOD} →
     * Document Signer → CSCA certificate chain and that the supplied Data Group
     * hashes match those signed in the SOD.
     *
     * <p>This is the authoritative, server-side passive-auth verdict that gates
     * NFC enroll/verify (WS2). Clients may run an advisory client-side chain
     * check, but the api trusts only this result and is <b>fail-closed</b>: any
     * transport error, malformed response, or non-authentic verdict means the
     * chip is treated as NOT authentic.</p>
     *
     * <p>Delegates to the biometric-processor's CPU-only passive-auth endpoint
     * (X-API-Key authenticated). The request carries the base64-encoded SOD plus
     * whichever Data Groups the caller read from the chip (at minimum DG1; DG2
     * etc. are optional but strengthen the hash-binding check).</p>
     *
     * @param sodBase64 base64-encoded {@code EF.SOD} (required)
     * @param dataGroupsBase64 map of DG name → base64 DG bytes
     *                         (e.g. {@code {"dg1": "...", "dg2": "..."}}); may be
     *                         empty but at least DG1 is recommended
     * @return the raw verdict map from the biometric-processor; on transport
     *         failure a {@code {success=false, ...}} error map (callers must
     *         fail-closed)
     */
    Map<String, Object> verifyNfcChipAuthenticity(String sodBase64,
                                                  Map<String, String> dataGroupsBase64);

    /**
     * Generates a liveness puzzle challenge from the biometric processor.
     *
     * @param userId optional user identifier
     * @param difficulty puzzle difficulty (easy, standard, hard)
     * @return Map containing puzzle data (puzzle_id, steps, timeout, etc.)
     */
    Map<String, Object> generateLivenessPuzzle(String userId, String difficulty);

    /**
     * Verifies liveness puzzle completion with frame evidence.
     *
     * @param puzzleId the puzzle identifier to verify
     * @param frames the captured video frames as evidence
     * @return Map containing verification result (success, liveness_confirmed, score, etc.)
     */
    Map<String, Object> verifyLivenessPuzzle(String puzzleId, List<MultipartFile> frames);

    /**
     * Server-validates a single completed biometric-puzzle training challenge.
     *
     * <p>Thin proxy to the biometric-processor {@code POST /liveness/verify-challenge}
     * route (pure structural validation — action enum, timestamp monotonicity,
     * duration + confidence floors; no ML). Backs the {@code BiometricPuzzlesPage}
     * training surface so a completed challenge is not resolved purely
     * client-side.</p>
     *
     * <p><b>Graceful degradation:</b> this is a lightweight TRAINING surface, not
     * a security gate (the real liveness gate is enrollment/verify). If the bio
     * service is unreachable or returns 5xx, the implementation returns a
     * soft-pass verdict ({@code verified=true},
     * {@code reason_code=VALIDATION_UNAVAILABLE}) so the training UI never
     * hard-blocks on infrastructure. A genuine bio rejection
     * ({@code verified=false} with a reason) is forwarded faithfully.</p>
     *
     * @param request the challenge completion record (snake_case keys matching
     *                 the bio {@code VerifyChallengeRequest}: action,
     *                 start_timestamp_ms, end_timestamp_ms, confidence,
     *                 tenant_id, user_id, metrics)
     * @return Map containing the verdict (verified, action, duration_seconds,
     *         reason_code, message)
     */
    Map<String, Object> verifyPuzzleChallenge(Map<String, Object> request);

    /**
     * Creates a server-issued, single-use, anti-replay PUZZLE SESSION on the
     * biometric-processor (CV-2 of the puzzle-as-login convergence — canonical
     * contract in {@code docs/superpowers/plans/2026-06-12-puzzle-session-convergence.md}).
     *
     * <p>Thin proxy to bio {@code POST /api/v1/liveness/puzzle-session} with body
     * {@code {tenant_id, user_id, allowed_challenge_types:[...], count, difficulty?}}.
     * bio randomly selects {@code count} challenges from
     * {@code allowedChallengeTypes} (server-randomized per attempt), stores the
     * session state (owner-bound to {@code user_id}+{@code tenant_id}, short TTL,
     * single-use) and returns {@code {session_id, challenges:[{action, params?}]}}.
     *
     * <p><b>Owner binding is SERVER-stamped.</b> The MFA-flow proxy MUST pass the
     * {@code userId}/{@code tenantId} it resolved from the in-progress MFA session
     * (never a client-supplied identity), so the issued session can only ever be
     * verdicted for the authenticating user.
     *
     * <p><b>Fail-closed:</b> any transport error / non-2xx returns an
     * {@code {success=false, message}} error map (no {@code session_id}) — the
     * caller surfaces this as a failure, never a silent pass.
     *
     * @param tenantId  owning tenant (server-resolved from the MFA session)
     * @param userId    owning user (server-resolved from the MFA session)
     * @param allowedChallengeTypes the challenge types bio may choose from (face
     *                  and/or hand); must be non-empty
     * @param count     how many challenges to issue (1..10)
     * @param difficulty optional difficulty hint (easy|standard|hard), or null
     * @return the bio response map ({@code session_id} + {@code challenges}), or a
     *         fail-closed error map on failure
     */
    Map<String, Object> createPuzzleSession(UUID tenantId,
                                            UUID userId,
                                            List<String> allowedChallengeTypes,
                                            int count,
                                            String difficulty);

    /**
     * Same as {@link #createPuzzleSession(UUID, UUID, List, int, String)}, also
     * telling bio whether the verdict may require the puzzle contract v2
     * binding-frame consistency check ({@code require_identity_binding}, from the
     * step's {@code alsoMatchFaceIdentity}). With {@code false} bio does not retain
     * the per-challenge face windows (a smaller session); a later binding-required
     * verdict then fails closed. Ignored by bio v1.
     *
     * <p>Default delegates to the 5-arg create so other implementations stay
     * source-compatible.
     */
    default Map<String, Object> createPuzzleSession(UUID tenantId,
                                                    UUID userId,
                                                    List<String> allowedChallengeTypes,
                                                    int count,
                                                    String difficulty,
                                                    boolean requireIdentityBinding) {
        return createPuzzleSession(tenantId, userId, allowedChallengeTypes, count, difficulty);
    }

    /**
     * Submits one completed challenge's traces to an existing puzzle session for
     * per-challenge scoring (UX feedback — NOT the auth gate; that is
     * {@link #getPuzzleVerdict}).
     *
     * <p>Thin proxy to bio
     * {@code POST /api/v1/liveness/puzzle-session/{session_id}/challenge} with the
     * caller's body {@code {action, metrics:{...}, start_timestamp_ms,
     * end_timestamp_ms, confidence}} forwarded as-is. bio scores the traces
     * against the ISSUED challenge (metric REQUIRED on this path), marks it
     * complete, and returns {@code {verified, action, reason_code?}}. An unknown,
     * expired, or consumed session yields a bio 404.
     *
     * <p><b>Fail-closed:</b> a 404 / other 4xx / 5xx / transport error returns an
     * {@code {success=false, message}} error map (never a {@code verified:true}).
     *
     * @param sessionId the opaque server-issued session id (path)
     * @param body the per-challenge submission (snake_case keys per the contract)
     * @return the bio per-challenge verdict map, or a fail-closed error map
     */
    Map<String, Object> submitPuzzleChallenge(String sessionId, Map<String, Object> body);

    /**
     * Requests the AUTHORITATIVE verdict for a puzzle session — the auth gate —
     * and CONSUMES the session (single-use).
     *
     * <p>Thin proxy to bio
     * {@code POST /api/v1/liveness/puzzle-session/{session_id}/verdict} with body
     * {@code {user_id, tenant_id}}. bio returns {@code {verified:bool}} =
     * (all issued challenges server-validated) AND (session owner ==
     * {@code user_id}+{@code tenant_id}) AND (not expired) AND (not already
     * consumed); the session is consumed on this call, so a replay of a captured
     * trace cannot pass (a second verdict returns false / 404).
     *
     * <p><b>Owner binding is SERVER-stamped.</b> {@code userId}/{@code tenantId}
     * MUST be the values resolved from the in-progress MFA session, never a
     * client-supplied identity — a session issued for A can never verdict B.
     *
     * <p><b>Fail-closed:</b> a 404 (unknown/expired) / other non-2xx / transport
     * error returns an {@code {success=false, message}} error map (no
     * {@code verified} key), which the handler treats as a hard fail.
     *
     * @param sessionId the opaque server-issued session id (path)
     * @param userId    requesting user (server-resolved; must match session owner)
     * @param tenantId  requesting tenant (server-resolved; must match session owner)
     * @return the bio verdict map ({@code {verified:bool}}), or a fail-closed
     *         error map on failure
     */
    Map<String, Object> getPuzzleVerdict(String sessionId, UUID userId, UUID tenantId);

    /**
     * Same AUTHORITATIVE, consuming verdict as
     * {@link #getPuzzleVerdict(String, UUID, UUID)}, for a PUZZLE step that ALSO
     * matches face identity ({@code puzzleConfig.alsoMatchFaceIdentity}).
     *
     * <p>Adds {@code require_identity_binding:true} and the client-declared
     * {@code binding_frame} ({@code {t, f:[96 ints]}} — timestamp + trace-subset
     * landmarks of the frame the identity embedding was computed from) to the bio
     * verdict body. Under bio's puzzle contract v2 ({@code PUZZLE_TRACE_V2_ENABLED})
     * the verdict then also requires that frame to lie inside a verified
     * face-challenge window of the SAME session with consistent geometry
     * (binding-frame consistency check: it only compares the client-declared frame
     * with the client's own trace, so it does NOT prove the embedding came from the
     * live capture); a {@code null}/malformed frame fails closed there. bio v2 then
     * answers {@code binding_checked:true} when the check ran and passed. On bio v1
     * the extra fields are ignored (legacy behaviour, no {@code binding_checked}).
     *
     * <p>Default implementation delegates to the 3-arg verdict (no binding) so
     * alternative implementations stay source-compatible.
     *
     * @param bindingFrame the client-declared binding frame, or {@code null}
     */
    default Map<String, Object> getPuzzleVerdictWithBinding(String sessionId, UUID userId, UUID tenantId,
                                                            Map<String, Object> bindingFrame) {
        return getPuzzleVerdict(sessionId, userId, tenantId);
    }

    /**
     * Same consuming, binding-required verdict as
     * {@link #getPuzzleVerdictWithBinding(String, UUID, UUID, Map)}, additionally
     * asking bio for the canonical {@code trace_digest} of the traces it scored
     * ({@code include_trace_digest:true}). Used by the ATTESTED puzzle binding
     * ({@code docs/ATTESTED_PUZZLE_BINDING.md}): the attested client's signature
     * must cover exactly this digest. A bio that does not return the digest makes
     * the attested step fail closed (the default here omits it).
     */
    default Map<String, Object> getPuzzleVerdictWithAttestedBinding(String sessionId, UUID userId, UUID tenantId,
                                                                    Map<String, Object> bindingFrame) {
        return getPuzzleVerdictWithBinding(sessionId, userId, tenantId, bindingFrame);
    }
}
