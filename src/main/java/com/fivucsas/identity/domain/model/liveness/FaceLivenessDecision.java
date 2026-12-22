package com.fivucsas.identity.domain.model.liveness;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * One decision about a face sample and its proof of a live person: what was
 * submitted, what proof it had, what the policy did and how it ended.
 *
 * <p>Written as exactly one audit row per decision, after the outcome is known, so
 * the rows answer "how many people signed in without a proof" and "how many of them
 * would have been stopped". It carries no biometric data: no image, no embedding, no
 * match score or distance.
 *
 * <p>The metadata keys below are the single definition shared by the writer
 * (AuditLogAdapter) and the reader (FaceLivenessReportAdapter).
 *
 * @param tenantId  the tenant whose policy decided (not always the user's home tenant)
 * @param mode      the effective policy mode (AUDIT or ENFORCE; OFF records nothing)
 * @param binding   why the embedding is (not) backed by an earlier puzzle, or null
 * @param step      "2/3" style position in the sign-in, or null for an enrollment
 */
public record FaceLivenessDecision(
        UUID tenantId,
        UUID userId,
        Event event,
        Flow flow,
        String mode,
        Evidence evidence,
        Outcome outcome,
        String binding,
        String step,
        String ipAddress,
        String userAgent) {

    public static final String KEY_FLOW = "flow";
    public static final String KEY_MODE = "mode";
    public static final String KEY_EVIDENCE = "evidence";
    public static final String KEY_OUTCOME = "outcome";
    public static final String KEY_CLIENT = "client";
    public static final String KEY_PAIRING = "pairing";
    public static final String KEY_STEP = "step";
    public static final String KEY_TENANT = "tenantId";

    /** The audit action of the row. */
    public enum Event {
        /** Embedding backed by an attested puzzle on exactly this embedding. */
        FACE_EMBEDDING_PAIRED,
        /** Embedding without a proof, let through because the tenant is measured only. */
        FACE_EMBEDDING_UNPAIRED,
        /** Embedding without a proof; the picture sent with it was checked instead. */
        FACE_EMBEDDING_REROUTED_TO_IMAGE,
        /** A picture is demanded because the sample had no proof (sign-in or enrollment). */
        FACE_IMAGE_REQUIRED,
        /** A picture was submitted and checked by the biometric processor. */
        FACE_IMAGE_CHECKED,
        /** Embedding enrollment without a proof, let through. */
        FACE_EMBEDDING_ENROLL_UNPAIRED,
        /** Embedding enrollment by an administrator for another user, let through. */
        FACE_EMBEDDING_ENROLL_ON_BEHALF
    }

    public enum Flow { SIGN_IN, ENROLLMENT }

    /** The proof that a live person was in front of the camera. */
    public enum Evidence {
        /** Hardware-attested puzzle that signed this embedding. */
        ATTESTED_PUZZLE,
        /** The biometric processor states that it checked the picture for a live person. */
        PHOTO_CHECK,
        /** No proof. */
        NONE
    }

    public enum Outcome {
        ACCEPTED,
        /** The face does not match the enrolled one. */
        NOT_MATCHED,
        /** The picture did not prove a live person. */
        LIVENESS_REFUSED,
        /** Not decided yet: the client was asked for a picture. */
        IMAGE_REQUESTED,
        /** The biometric processor did not answer or failed. */
        UNAVAILABLE,
        /** The biometric processor answered without a verdict (for example no face found). */
        NO_VERDICT
    }

    /** Whether the client is a browser (it can answer the picture request) or an app. */
    public enum Client {
        BROWSER, APP, UNKNOWN;

        static Client of(String userAgent) {
            if (userAgent == null || userAgent.isBlank()) {
                return UNKNOWN;
            }
            return userAgent.startsWith("Mozilla/") ? BROWSER : APP;
        }
    }

    public Client client() {
        return Client.of(userAgent);
    }

    /** The structured part of the audit row. */
    public Map<String, Object> metadata() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(KEY_FLOW, flow.name());
        out.put(KEY_MODE, mode);
        out.put(KEY_EVIDENCE, evidence.name());
        out.put(KEY_OUTCOME, outcome.name());
        out.put(KEY_CLIENT, client().name());
        if (binding != null) {
            out.put(KEY_PAIRING, binding);
        }
        if (step != null) {
            out.put(KEY_STEP, step);
        }
        if (tenantId != null) {
            out.put(KEY_TENANT, tenantId.toString());
        }
        return out;
    }
}
