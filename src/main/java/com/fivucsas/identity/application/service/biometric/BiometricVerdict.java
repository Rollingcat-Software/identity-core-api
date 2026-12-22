package com.fivucsas.identity.application.service.biometric;

import com.fivucsas.identity.application.port.output.BiometricErrorCode;

import java.util.Map;
import java.util.Set;

/**
 * The one reading of a verification answer of the biometric-processor (face, voice or
 * puzzle). Fail closed: only the processor's own {@code verified} field accepts, there is
 * no fallback on a confidence value (INVESTIGATION_FAILOPEN_2026-05-07.md F3).
 *
 * <p>{@link #NOT_JUDGED} is the only outcome that costs the user no login attempt: the
 * sample was never compared, so refusing it says nothing about a guess. Every other
 * outcome than {@link #VERIFIED} is a judged failure, also a 4xx answer.</p>
 */
public enum BiometricVerdict {

    /** The processor accepted the sample. */
    VERIFIED,
    /** The processor compared the sample and refused it. */
    NOT_VERIFIED,
    /** The processor found a photo, a screen or no live person. */
    SPOOF,
    /** An answer without {@code verified}: a refused request (4xx) or a broken contract. */
    NO_VERDICT,
    /** Outage: the sample was not judged. The user may try again later. */
    NOT_JUDGED;

    private static final Set<String> SPOOF_CODES = Set.of(
            BiometricErrorCode.SPOOF_DETECTED,
            BiometricErrorCode.LIVENESS_FAILED,
            BiometricErrorCode.ANTISPOOF_BLOCKED);

    public static BiometricVerdict of(Map<String, Object> answer) {
        if (answer == null) {
            return NO_VERDICT;
        }
        if (answer.get("error_code") instanceof String code) {
            if (BiometricErrorCode.SERVICE_UNAVAILABLE.equals(code)) {
                return NOT_JUDGED;
            }
            if (SPOOF_CODES.contains(code)) {
                return SPOOF;
            }
        }
        Object verified = answer.get("verified");
        if (verified == null) {
            return NO_VERDICT;
        }
        return Boolean.TRUE.equals(verified) || "true".equalsIgnoreCase(String.valueOf(verified))
                ? VERIFIED : NOT_VERIFIED;
    }
}
