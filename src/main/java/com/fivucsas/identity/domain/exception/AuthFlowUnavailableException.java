package com.fivucsas.identity.domain.exception;

/**
 * Thrown when the tenant's auth-flow configuration cannot be read during login
 * (e.g. a {@code DataAccessException} on the flow lookup after the password was
 * verified).
 *
 * <p>Fail-closed: the request must NOT mint a token when the flow that decides
 * how many factors are required cannot be evaluated — otherwise a two-step MFA
 * tenant could be downgraded to a single-factor login by a transient DB error.
 * Mapped to HTTP 503 (retryable), unlike an unknown evaluation failure, which
 * fails closed as invalid credentials.</p>
 */
public class AuthFlowUnavailableException extends DomainException {

    private static final String DEFAULT_MESSAGE = "Authentication is temporarily unavailable. Please try again later.";
    private static final String ERROR_CODE = "AUTH_FLOW_UNAVAILABLE";

    public AuthFlowUnavailableException() {
        super(DEFAULT_MESSAGE, ERROR_CODE);
    }

    public AuthFlowUnavailableException(Throwable cause) {
        super(DEFAULT_MESSAGE, ERROR_CODE, cause);
    }
}