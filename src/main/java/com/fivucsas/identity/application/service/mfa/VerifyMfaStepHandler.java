package com.fivucsas.identity.application.service.mfa;

import com.fivucsas.identity.domain.model.auth.AuthMethodType;
import com.fivucsas.identity.entity.MfaSession;
import com.fivucsas.identity.entity.User;

import java.util.Map;

/**
 * Strategy for verifying a single step of an N-step MFA flow.
 *
 * <p>One implementation exists per {@link AuthMethodType}; Spring auto-injects
 * the {@code List<VerifyMfaStepHandler>} into {@link VerifyMfaStepService},
 * which indexes them into an {@link java.util.EnumMap} keyed by
 * {@link #supports()}. Each handler is a thin wrapper around the per-method
 * correctness check that previously lived inline in
 * {@code AuthController.verifyMfaStep}.
 *
 * <p>Handlers MUST NOT:
 * <ul>
 *   <li>Mutate the {@link MfaSession} (step counter, completed methods).</li>
 *   <li>Emit audit log entries.</li>
 *   <li>Mint JWTs or refresh tokens.</li>
 * </ul>
 * Those concerns are owned by the orchestrator. Handlers do exactly one
 * thing: verify whether the supplied {@code data} satisfies their method.
 */
public interface VerifyMfaStepHandler {

    AuthMethodType supports();

    MfaStepResult verify(MfaSession session, User user, Map<String, Object> data);

    /**
     * Whether {@link #verify} calls another service over the network (the
     * biometric-processor, an SMS verification provider). The orchestrator then
     * runs it with no database transaction and no pooled connection held
     * (identity-core-api #285); a handler that only reads or writes this
     * service's own stores is verified inside the step transaction, under the
     * MFA session row lock. A handler that answers {@code true} must not rely on a
     * caller transaction: each of its own database calls runs in its own short
     * transaction.
     */
    default boolean callsRemoteService() {
        return false;
    }
}
