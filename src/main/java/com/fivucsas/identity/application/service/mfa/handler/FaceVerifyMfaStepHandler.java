package com.fivucsas.identity.application.service.mfa.handler;

import com.fivucsas.identity.application.port.output.AuditLogPort;
import com.fivucsas.identity.application.port.output.BiometricServicePort;
import com.fivucsas.identity.application.service.ClientSideEmbeddingPolicy;
import com.fivucsas.identity.application.service.FaceEmbeddingLivenessPolicy;
import com.fivucsas.identity.application.service.liveness.FaceVerdict;
import com.fivucsas.identity.application.service.mfa.LivenessEmbeddingDigest;
import com.fivucsas.identity.application.service.mfa.MfaFailureNotice;
import com.fivucsas.identity.application.service.mfa.MfaFailureReasons;
import com.fivucsas.identity.application.service.mfa.MfaStepResult;
import com.fivucsas.identity.application.service.mfa.VerifyMfaStepHandler;
import com.fivucsas.identity.domain.model.auth.AuthMethodType;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Event;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Evidence;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Flow;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Outcome;
import com.fivucsas.identity.entity.MfaSession;
import com.fivucsas.identity.entity.User;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;

@Component
@RequiredArgsConstructor
@Slf4j
public class FaceVerifyMfaStepHandler implements VerifyMfaStepHandler {

    private final BiometricServicePort biometricService;
    // Phase 5 (sub-project A): gates the client-side-embedding path. Default OFF
    // means the legacy image path below is byte-identical to before.
    private final ClientSideEmbeddingPolicy clientSideEmbeddingPolicy;
    // Gap Ü2: what to do with an embedding FACE factor that has no liveness
    // factor (PUZZLE) before it. Default AUDIT = unchanged behaviour + audit.
    private final FaceEmbeddingLivenessPolicy livenessPolicy;
    private final AuditLogPort auditLogPort;

    /** Non-terminal status asking the client to re-send the step with an image. */
    public static final String STATUS_FACE_IMAGE_REQUIRED = "FACE_IMAGE_REQUIRED";

    /** How (or why not) this FACE embedding is backed by an earlier bound PUZZLE. */
    enum Pairing {
        /** An earlier PUZZLE's ATTESTED identity binding matched exactly this embedding. */
        PAIRED,
        /** No PUZZLE completed earlier in the session. */
        NO_PUZZLE,
        /**
         * A PUZZLE completed, but without ATTESTED identity binding (no embedding
         * pinned): liveness-only, or the non-attested binding check, which a
         * modified client can pass with an embedding that is not from the capture.
         */
        PUZZLE_NOT_BOUND,
        /** A bound PUZZLE pinned a different embedding than the one sent here. */
        EMBEDDING_MISMATCH
    }

    static Pairing pairingOf(MfaSession session, List<Double> embedding) {
        if (!session.getCompletedMethods().contains(AuthMethodType.PUZZLE.name())) {
            return Pairing.NO_PUZZLE;
        }
        String pinned = session.getLivenessEmbeddingSha256();
        if (pinned == null || pinned.isBlank()) {
            return Pairing.PUZZLE_NOT_BOUND;
        }
        return LivenessEmbeddingDigest.matches(pinned, embedding) ? Pairing.PAIRED : Pairing.EMBEDDING_MISMATCH;
    }

    @Override
    public AuthMethodType supports() {
        return AuthMethodType.FACE;
    }

    @Override
    public MfaStepResult verify(MfaSession session, User user, Map<String, Object> data) {
        // Cache user-id once to keep the entity.User boundary surface
        // (ArchUnit UserDomainBoundaryTest) at one call site per method —
        // matches the pattern in FaceAuthHandler.
        UUID userId = user.getId();

        // ROUTING (Phase 5, sub-project A): when the client-side-embedding path is
        // ON for this tenant AND the payload carries a precomputed embedding (512
        // floats — the raw image never left the device), match against the bio
        // /verify-embedding endpoint. Otherwise fall through to the UNCHANGED
        // legacy image path. Default OFF (policy + no embedding) ⇒ identical to
        // the pre-Phase-5 behaviour.
        //
        // LIVENESS (gap Ü2): an embedding carries no frame, so bio cannot run PAD
        // on it. The ONLY liveness evidence this handler accepts for an embedding
        // is a PUZZLE completed EARLIER in the same MFA session whose ATTESTED
        // identity binding ran and passed AND matched EXACTLY this embedding: the
        // PUZZLE handler pins the SHA-256 of the vector it matched on the session
        // (livenessEmbeddingSha256) only on the attested path (the device key
        // signed that vector with the scored trace), and this step must send the
        // same vector. A PUZZLE without binding proves only that SOME live person
        // did it, not whose face it was; the non-attested binding check compares
        // client data with client data, so a modified client can pass it with a
        // photo-derived embedding. Neither counts (pairing = NO_PUZZLE /
        // PUZZLE_NOT_BOUND / EMBEDDING_MISMATCH → unpaired).
        // FaceEmbeddingLivenessPolicy decides — BEFORE any matching, so the
        // response never reveals whether the face would have matched:
        //   OFF     → embedding path as before, no audit;
        //   AUDIT   → embedding path; a missing proof is only recorded;
        //   ENFORCE → paired: embedding path;
        //             unpaired with an image in the same payload: the image path
        //             (bio passive PAD);
        //             unpaired, no image: a non-terminal FACE_IMAGE_REQUIRED
        //             challenge (no strike, no completed method, no advance).
        // In AUDIT and ENFORCE every decision, the plain image path included, writes
        // ONE audit row AFTER the outcome is known (FaceLivenessDecision), so the
        // report can tell a real person without a proof from a stranger who did not
        // match. An acceptance on the image path of an ENFORCE tenant also needs the
        // processor's own statement that it checked for a live person.
        // A PUZZLE completed AFTER FACE does not count (deliberate trade-off; no
        // production flow has that order).
        List<Double> embedding = extractEmbedding(data.get("embedding"));
        boolean embeddingPathEnabled =
                clientSideEmbeddingPolicy.isEnabledForTenant(session.getTenantId());
        Attempt attempt = new Attempt(session, userId, livenessPolicy.modeFor(session.getTenantId()));
        String image = imageOf(data);
        if (embeddingPathEnabled && embedding != null && !embedding.isEmpty()) {
            Pairing pairing = pairingOf(session, embedding);
            if (pairing != Pairing.PAIRED && attempt.enforced()) {
                if (image != null) {
                    return verifyImage(attempt, Event.FACE_EMBEDDING_REROUTED_TO_IMAGE, pairing, image);
                }
                record(attempt, Event.FACE_IMAGE_REQUIRED, pairing, Evidence.NONE, Outcome.IMAGE_REQUESTED);
                return MfaStepResult.challenge(imageRequiredBody(session));
            }
            return verifyEmbedding(attempt, pairing, embedding);
        }

        if (image == null) {
            return MfaStepResult.fail(MfaFailureReasons.MISSING_FACE_IMAGE);
        }
        return verifyImage(attempt, Event.FACE_IMAGE_CHECKED, null, image);
    }

    /** One FACE submission and the policy mode that applies to it. */
    private record Attempt(MfaSession session, UUID userId, FaceEmbeddingLivenessPolicy.Mode mode) {
        boolean enforced() {
            return mode == FaceEmbeddingLivenessPolicy.Mode.ENFORCE;
        }
    }

    private MfaStepResult verifyEmbedding(Attempt attempt, Pairing pairing, List<Double> embedding) {
        boolean paired = pairing == Pairing.PAIRED;
        Event event = paired ? Event.FACE_EMBEDDING_PAIRED : Event.FACE_EMBEDDING_UNPAIRED;
        UUID tenantId = attempt.session().getTenantId();
        FaceVerdict verdict = ask(attempt, event, pairing, () -> biometricService.verifyEmbedding(
                tenantId != null ? tenantId.toString() : null, attempt.userId(), embedding));
        return conclude(attempt, event, pairing, verdict,
                paired ? Evidence.ATTESTED_PUZZLE : Evidence.NONE);
    }

    /** The image path: bio /verify runs passive PAD on the frame, then matches. */
    private MfaStepResult verifyImage(Attempt attempt, Event event, Pairing pairing, String image) {
        byte[] bytes = Base64.getDecoder().decode(
                image.contains(",") ? image.substring(image.indexOf(",") + 1) : image);
        MultipartFile faceFile = new InMemoryFaceImage(bytes);

        FaceVerdict verdict = ask(attempt, event, pairing,
                () -> biometricService.verifyFace(attempt.userId(), faceFile));
        if (attempt.enforced()) {
            verdict = verdict.requirePhotoCheck();
        }
        return conclude(attempt, event, pairing, verdict, verdict.evidence());
    }

    /** Asks the processor; a call that throws is recorded as unavailable and stays an error. */
    private FaceVerdict ask(Attempt attempt, Event event, Pairing pairing, Supplier<Map<String, Object>> call) {
        try {
            return FaceVerdict.of(call.get());
        } catch (RuntimeException e) {
            record(attempt, event, pairing, Evidence.NONE, Outcome.UNAVAILABLE);
            throw e;
        }
    }

    private MfaStepResult conclude(Attempt attempt, Event event, Pairing pairing,
                                   FaceVerdict verdict, Evidence evidence) {
        record(attempt, event, pairing, evidence, verdict.outcome());
        if (verdict.accepted()) {
            return MfaStepResult.ok();
        }
        log.warn("AUDIT: MFA face step refused ({}): {} — userId={}",
                event, verdict.failureReason(), attempt.userId());
        return MfaStepResult.fail(verdict.failureReason());
    }

    private static String imageOf(Map<String, Object> data) {
        Object raw = data.get("image");
        if (raw instanceof String s && !s.isBlank()) {
            return s;
        }
        return null;
    }

    private static Map<String, Object> imageRequiredBody(MfaSession session) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", STATUS_FACE_IMAGE_REQUIRED);
        body.put("method", AuthMethodType.FACE.name());
        body.put("requiredInput", "image");
        body.put("currentStep", session.getCurrentStep());
        body.put("totalSteps", session.getTotalSteps());
        body.put("message", MfaFailureNotice.IMAGE_REQUIRED_MESSAGE);
        return body;
    }

    /**
     * Best-effort audit row (never the image or the embedding). An audit failure must
     * never change the login outcome. OFF records nothing.
     */
    private void record(Attempt attempt, Event event, Pairing pairing, Evidence evidence, Outcome outcome) {
        if (attempt.mode() == FaceEmbeddingLivenessPolicy.Mode.OFF) {
            return;
        }
        MfaSession session = attempt.session();
        try {
            auditLogPort.logFaceLivenessDecision(new FaceLivenessDecision(
                    session.getTenantId(), attempt.userId(), event, Flow.SIGN_IN, attempt.mode().name(),
                    evidence, outcome, pairing != null ? pairing.name() : null,
                    session.getCurrentStep() + "/" + session.getTotalSteps(),
                    session.getIpAddress(), session.getUserAgent()));
        } catch (RuntimeException e) {
            log.warn("Failed to write {} audit event for userId={}: {}", event, attempt.userId(), e.getMessage());
        }
    }

    /**
     * Coerces the {@code embedding} payload field (a JSON array deserialized into
     * a {@code List<?>} of {@link Number}, or absent) into a {@code List<Double>}.
     * Returns null when the value is absent or not a list; a non-numeric element
     * makes the whole embedding invalid (null) so a malformed payload falls back
     * to the legacy image path rather than sending garbage to the bio service.
     */
    private static List<Double> extractEmbedding(Object raw) {
        if (!(raw instanceof List<?> list)) {
            return null;
        }
        if (list.isEmpty()) {
            return List.of();
        }
        List<Double> out = new ArrayList<>(list.size());
        for (Object el : list) {
            if (el instanceof Number n) {
                out.add(n.doubleValue());
            } else {
                return null; // malformed element → not a usable embedding
            }
        }
        return out;
    }

    private record InMemoryFaceImage(byte[] bytes) implements MultipartFile {
        @Override public String getName() { return "file"; }
        @Override public String getOriginalFilename() { return "face.jpg"; }
        @Override public String getContentType() { return "image/jpeg"; }
        @Override public boolean isEmpty() { return bytes.length == 0; }
        @Override public long getSize() { return bytes.length; }
        @Override public byte[] getBytes() { return bytes; }
        @Override public InputStream getInputStream() { return new ByteArrayInputStream(bytes); }
        @Override public void transferTo(java.io.File dest) throws java.io.IOException {
            java.nio.file.Files.write(dest.toPath(), bytes);
        }
    }
}
