package com.fivucsas.identity.application.service.mfa.handler;

import com.fivucsas.identity.application.service.ClientSideEmbeddingPolicy;
import com.fivucsas.identity.application.service.liveness.FaceSampleCheck;
import com.fivucsas.identity.application.service.liveness.FaceSampleCheck.Attempt;
import com.fivucsas.identity.application.service.liveness.FaceVerdict;
import com.fivucsas.identity.application.service.mfa.LivenessEmbeddingDigest;
import com.fivucsas.identity.application.service.mfa.MfaFailureNotice;
import com.fivucsas.identity.application.service.mfa.MfaFailureReasons;
import com.fivucsas.identity.application.service.mfa.MfaStepResult;
import com.fivucsas.identity.application.service.mfa.VerifyMfaStepHandler;
import com.fivucsas.identity.domain.model.auth.AuthMethodType;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Event;
import com.fivucsas.identity.entity.MfaSession;
import com.fivucsas.identity.entity.User;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Component
@RequiredArgsConstructor
public class FaceVerifyMfaStepHandler implements VerifyMfaStepHandler {

    // Phase 5 (sub-project A): gates the client-side-embedding path. Default OFF
    // means the image path only.
    private final ClientSideEmbeddingPolicy clientSideEmbeddingPolicy;
    // Gap Ü2: checks the sample, applies the tenant's liveness mode and records the decision.
    private final FaceSampleCheck faceSampleCheck;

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
        Attempt attempt = new Attempt(session.getTenantId(), userId,
                session.getCurrentStep() + "/" + session.getTotalSteps(),
                session.getIpAddress(), session.getUserAgent());
        String image = imageOf(data);
        if (embeddingPathEnabled && embedding != null && !embedding.isEmpty()) {
            Pairing pairing = pairingOf(session, embedding);
            boolean paired = pairing == Pairing.PAIRED;
            if (paired || !faceSampleCheck.enforced(session.getTenantId())) {
                return result(faceSampleCheck.embedding(attempt, paired, pairing.name(), embedding));
            }
            if (image != null) {
                return result(faceSampleCheck.picture(
                        attempt, Event.FACE_EMBEDDING_REROUTED_TO_IMAGE, pairing.name(), image));
            }
            faceSampleCheck.pictureRequested(attempt, pairing.name());
            return MfaStepResult.challenge(imageRequiredBody(session));
        }

        if (image == null) {
            return MfaStepResult.fail(MfaFailureReasons.MISSING_FACE_IMAGE);
        }
        return result(faceSampleCheck.picture(attempt, image));
    }

    private static MfaStepResult result(FaceVerdict verdict) {
        return verdict.accepted() ? MfaStepResult.ok() : MfaStepResult.fail(verdict.failureReason());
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
}
