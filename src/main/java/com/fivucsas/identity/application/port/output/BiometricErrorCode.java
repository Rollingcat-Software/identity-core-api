package com.fivucsas.identity.application.port.output;

/**
 * The {@code error_code} values an answer of {@link BiometricServicePort} can carry that
 * this service acts on. Any other code of the biometric-processor is passed through as is.
 */
public final class BiometricErrorCode {

    /**
     * Nothing was judged: the processor was not asked (breaker open, all slots taken),
     * did not answer (timeout, transport error), failed (5xx) or turned the call away
     * before looking at the sample (its own API key check or rate limit).
     */
    public static final String SERVICE_UNAVAILABLE = "SERVICE_UNAVAILABLE";

    /** The picture has no content; refused here, the processor is not asked. */
    public static final String EMPTY_IMAGE = "EMPTY_IMAGE";

    /** bio {@code /verify} HTTP 400: the picture does not show a live person. */
    public static final String LIVENESS_FAILED = "LIVENESS_FAILED";
    /** bio {@code /verify} HTTP 403: the anti-spoof pipeline blocked the picture. */
    public static final String ANTISPOOF_BLOCKED = "ANTISPOOF_BLOCKED";
    /** bio domain error HTTP 403: a presentation attack was detected. */
    public static final String SPOOF_DETECTED = "SPOOF_DETECTED";

    private BiometricErrorCode() {
    }
}
