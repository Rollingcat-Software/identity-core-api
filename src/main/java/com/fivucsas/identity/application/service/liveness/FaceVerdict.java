package com.fivucsas.identity.application.service.liveness;

import com.fivucsas.identity.application.service.mfa.MfaFailureReasons;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Evidence;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Outcome;

import java.util.Map;
import java.util.Set;

/**
 * The one reading of a biometric-processor face answer. Fail closed:
 * <ol>
 *   <li>a refusal code (spoof, liveness) is a refusal, whatever else is in the answer;</li>
 *   <li>only the processor's {@code verified} field accepts; there is no fallback on a
 *       confidence value (INVESTIGATION_FAILOPEN_2026-05-07.md F3);</li>
 *   <li>a missing answer or a missing {@code verified} is never an acceptance.</li>
 * </ol>
 *
 * @param failureReason null when the outcome is ACCEPTED
 */
public record FaceVerdict(Outcome outcome, String failureReason, Evidence evidence) {

    /** Refusal codes of bio {@code /verify}: a picture or screen instead of a person. */
    private static final Set<String> SPOOF_CODES = Set.of("SPOOF_DETECTED", "ANTISPOOF_BLOCKED");
    private static final String LIVENESS_FAILED = "LIVENESS_FAILED";
    /** Set by the outbound adapter: no answer (breaker open), or a failed call. */
    public static final String SERVICE_UNAVAILABLE = "SERVICE_UNAVAILABLE";
    public static final String SERVICE_FAILED = "SERVICE_FAILED";

    public static FaceVerdict of(Map<String, Object> answer) {
        if (answer == null) {
            return new FaceVerdict(Outcome.NO_VERDICT, MfaFailureReasons.FACE_VERIFIER_NO_VERDICT, Evidence.NONE);
        }
        Evidence evidence = photoCheckStated(answer) ? Evidence.PHOTO_CHECK : Evidence.NONE;
        String code = answer.get("error_code") instanceof String s ? s : "";
        if (SPOOF_CODES.contains(code)) {
            return new FaceVerdict(Outcome.LIVENESS_REFUSED, MfaFailureReasons.FACE_SPOOF_DETECTED, Evidence.NONE);
        }
        if (LIVENESS_FAILED.equals(code)) {
            return new FaceVerdict(Outcome.LIVENESS_REFUSED, MfaFailureReasons.FACE_LIVENESS_NOT_PROVEN, Evidence.NONE);
        }
        Object verified = answer.get("verified");
        if (verified == null) {
            Outcome outcome = SERVICE_UNAVAILABLE.equals(code) || SERVICE_FAILED.equals(code)
                    ? Outcome.UNAVAILABLE : Outcome.NO_VERDICT;
            return new FaceVerdict(outcome, MfaFailureReasons.FACE_VERIFIER_NO_VERDICT, Evidence.NONE);
        }
        boolean accepted = Boolean.TRUE.equals(verified) || "true".equalsIgnoreCase(String.valueOf(verified));
        return accepted
                ? new FaceVerdict(Outcome.ACCEPTED, null, evidence)
                : new FaceVerdict(Outcome.NOT_MATCHED, MfaFailureReasons.FACE_MISMATCH, evidence);
    }

    /**
     * The rule of an enforced tenant for a picture: an acceptance counts only when the
     * processor states that it checked for a live person. An older or degraded processor
     * that only matched the face is therefore a refusal, not a sign-in.
     */
    public FaceVerdict requirePhotoCheck() {
        if (outcome == Outcome.ACCEPTED && evidence != Evidence.PHOTO_CHECK) {
            return new FaceVerdict(Outcome.LIVENESS_REFUSED, MfaFailureReasons.FACE_LIVENESS_NOT_PROVEN, Evidence.NONE);
        }
        return this;
    }

    public boolean accepted() {
        return outcome == Outcome.ACCEPTED;
    }

    /** bio {@code /verify}: {@code "liveness": {"checked": true, "is_live": true, ...}}. */
    private static boolean photoCheckStated(Map<String, Object> answer) {
        return answer.get("liveness") instanceof Map<?, ?> liveness
                && Boolean.TRUE.equals(liveness.get("checked"))
                && Boolean.TRUE.equals(liveness.get("is_live"));
    }
}
