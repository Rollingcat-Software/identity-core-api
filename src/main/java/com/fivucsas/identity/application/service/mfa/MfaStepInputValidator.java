package com.fivucsas.identity.application.service.mfa;

import com.fivucsas.identity.application.service.biometric.EmbeddingFormat;
import com.fivucsas.identity.domain.model.auth.AuthMethodType;

import java.util.List;
import java.util.Map;

/**
 * Rejects malformed step payloads BEFORE an attempt is reserved, for every method.
 *
 * <p>Every handler casts its string inputs with {@code (String) data.get(key)}. A JSON
 * number or object where a string is expected used to throw a {@code ClassCastException}
 * inside the handler, after the attempt had already been reserved, and so cost a strike
 * for a request that judged no guess (five of them locked the factor). This validator
 * checks the shape up front so the service answers HTTP 400 with no reservation made.</p>
 *
 * <p>An embedding must also have the right length and finite numbers in a sane range
 * ({@link EmbeddingFormat}): the comparison of a made-up vector with overflowing values
 * must never decide a login.</p>
 */
public final class MfaStepInputValidator {

    private MfaStepInputValidator() {
    }

    /**
     * @return null when the payload is well typed, otherwise a short non-sensitive
     * description of the first malformed field
     */
    public static String validate(AuthMethodType method, Map<String, Object> data) {
        if (method == null || data == null || data.isEmpty()) {
            return null;
        }
        for (String key : stringKeysOf(method)) {
            Object value = data.get(key);
            if (value != null && !(value instanceof String)) {
                return key + " must be a string";
            }
        }
        EmbeddingFormat format = embeddingFormatOf(method);
        Object embedding = data.get("embedding");
        if (format != null && embedding != null) {
            if (!(embedding instanceof List<?> values)) {
                return "embedding must be a list of numbers";
            }
            // An empty list means "no embedding": the handler takes its other path.
            String problem = values.isEmpty() ? null : format.problemOf(values);
            if (problem != null) {
                return problem;
            }
        }
        if (method == AuthMethodType.PUZZLE) {
            Object bindingFrame = data.get("binding_frame");
            if (bindingFrame != null && !(bindingFrame instanceof Map<?, ?>)) {
                return "binding_frame must be an object";
            }
            Object attestation = data.get("attestation");
            if (attestation != null && !(attestation instanceof Map<?, ?>)) {
                return "attestation must be an object";
            }
        }
        return null;
    }

    /** The embedding a method accepts, or null when it takes none. A PUZZLE binds a face. */
    private static EmbeddingFormat embeddingFormatOf(AuthMethodType method) {
        return switch (method) {
            case FACE, PUZZLE -> EmbeddingFormat.FACE;
            case VOICE -> EmbeddingFormat.VOICE;
            default -> null;
        };
    }

    private static List<String> stringKeysOf(AuthMethodType method) {
        return switch (method) {
            case PASSWORD -> List.of("password");
            case EMAIL_OTP, SMS_OTP, TOTP -> List.of("code");
            case APPROVE_LOGIN -> List.of("approveSessionId", "sessionId");
            case QR_CODE -> List.of("qrSessionId", "sessionId", "token");
            case FINGERPRINT, HARDWARE_KEY, PASSKEY -> List.of("assertion");
            case NFC_DOCUMENT -> List.of("nfcData");
            case VOICE -> List.of("voiceData");
            case FACE -> List.of("image");
            case PUZZLE -> List.of("puzzle_session_id", "puzzleSessionId");
            default -> List.of();
        };
    }
}
