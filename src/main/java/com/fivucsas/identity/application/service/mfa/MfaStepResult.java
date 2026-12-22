package com.fivucsas.identity.application.service.mfa;

/**
 * Outcome of a single MFA step verification handler invocation.
 *
 * <p>The handler is responsible only for the per-method correctness check
 * (e.g. did this OTP code validate? did this WebAuthn assertion verify?).
 * Cross-cutting concerns — same-method reuse guards, audit logging,
 * MFA session step advancement, JWT minting, RFC 8176 {@code amr}
 * accumulation — remain in {@link VerifyMfaStepService}.
 *
 * <p>{@code valid=true} means the per-method check passed. {@code valid=false}
 * is non-fatal: the orchestrator turns it into a {@code status=FAILED} HTTP
 * response so the user can retry the same step.
 *
 * <p>{@code challenge}-style intermediate responses (WebAuthn challenge
 * generation) are signalled via {@link #challengeResponse()} — the orchestrator
 * short-circuits and returns it as-is without advancing the session.
 *
 * <p>{@code notJudged} means the verifier could not judge the submitted factor (an outage).
 * It is not a wrong guess, so the orchestrator gives the reserved attempt back and asks the
 * user to try again later.
 *
 * <p>{@code failureReason} is optional: when a handler sets it, that value is
 * the audit reason for the failed step (see {@link MfaFailureReasons}).
 */
public record MfaStepResult(
        boolean valid,
        java.util.Map<String, Object> challengeResponse,
        String failureReason,
        Runnable onSuccess,
        boolean notJudged
) {
    public MfaStepResult(boolean valid, java.util.Map<String, Object> challengeResponse) {
        this(valid, challengeResponse, null, null, false);
    }

    public MfaStepResult(boolean valid, java.util.Map<String, Object> challengeResponse, String failureReason) {
        this(valid, challengeResponse, failureReason, null, false);
    }

    public static MfaStepResult ok() {
        return new MfaStepResult(true, null);
    }

    /**
     * A passed check with a side effect that must run only once the verified step
     * has actually been applied and committed (for example marking a phone
     * verified after a remote SMS check). Never runs when the step is discarded.
     */
    public static MfaStepResult ok(Runnable onSuccess) {
        return new MfaStepResult(true, null, null, onSuccess, false);
    }

    public static MfaStepResult fail() {
        return new MfaStepResult(false, null);
    }

    /**
     * A failed check whose cause only the handler knows (for example a face
     * mismatch versus a missing capture). The orchestrator audits this reason
     * instead of guessing one from the request payload.
     */
    public static MfaStepResult fail(String failureReason) {
        return new MfaStepResult(false, null, failureReason);
    }

    /** The verifier could not judge the factor (see {@link #notJudged()}). */
    public static MfaStepResult unavailable() {
        return new MfaStepResult(false, null, MfaFailureReasons.VERIFIER_UNAVAILABLE, null, true);
    }

    public static MfaStepResult challenge(java.util.Map<String, Object> body) {
        return new MfaStepResult(false, body);
    }

    /** Whether the verifier judged the factor and refused it: the only outcome that is a strike. */
    public boolean isJudgedFailure() {
        return !valid && !isChallenge() && !notJudged;
    }

    public boolean isChallenge() {
        return challengeResponse != null;
    }
}
