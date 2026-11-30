package com.fivucsas.identity.application.service;

import com.fivucsas.identity.application.port.output.AuditLogPort;
import com.fivucsas.identity.domain.exception.AccountLockedException;
import com.fivucsas.identity.domain.exception.AccountNotActiveException;
import com.fivucsas.identity.domain.model.auth.AuthMethodType;
import com.fivucsas.identity.entity.LoginFactorAttempt;
import com.fivucsas.identity.entity.LoginFactorAttemptId;
import com.fivucsas.identity.entity.User;
import com.fivucsas.identity.repository.LoginFactorAttemptRepository;
import com.fivucsas.identity.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

/**
 * Single, path-independent gate for per-account login state: temporary lockout
 * (NIST 800-63B 5-strike) and administrative account status (ACTIVE vs
 * SUSPENDED / INACTIVE).
 *
 * <p><b>SECURITY (2026-06-01, LOGIC_AUDIT + staging verification).</b> Two bugs:
 * <ol>
 *   <li>The strike counter + status check used to live ONLY inside
 *       {@code AuthenticateUserService.execute} (the legacy password path); the
 *       identifier-first and the live config-driven {@code /auth/mfa/step} engine
 *       skipped them, so lockout was bypassable and suspended users could still
 *       authenticate.</li>
 *   <li>Even on the legacy path the lock NEVER PERSISTED: the increment was saved
 *       inside the {@code @Transactional} login method and then discarded when it
 *       threw {@code InvalidCredentialsException} — Spring rolled the whole
 *       transaction (including the counter save) back. Verified on staging: 6 wrong
 *       passwords left {@code failed_login_attempts = 0}.</li>
 * </ol>
 * This guard fixes both: the mutating operations run in their OWN committed
 * transaction ({@link Propagation#REQUIRES_NEW}) so they survive the caller's
 * rollback-on-throw, and every login entry point calls the same gate.
 *
 * <p><b>SECURITY (defect K3, 2026-11-30).</b> The strike counter used to be a
 * single account-wide number that ANY successful factor reset. A caller who
 * knows the password could then loop "fail FACE 4x → submit password (counter
 * reset) → fail FACE again" with no bound. Strikes and locks are now kept per
 * {@code (user, AuthMethodType)} in {@code login_factor_attempts}:
 * <ul>
 *   <li>a factor's strikes are cleared only when THAT factor succeeds;</li>
 *   <li>all strikes are cleared only when the whole MFA flow completes
 *       ({@link #recordFlowCompleted(UUID)});</li>
 *   <li>FACE therefore locks on its own 5th failure and a password success no
 *       longer buys more FACE attempts.</li>
 * </ul>
 * The legacy account-level {@code users.locked_until} check is retained (an
 * administrative or pre-K3 lock still applies); it is no longer derived from
 * factor failures.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class LoginAccountStateGuard {

    /** NIST 800-63B online-guessing throttle. */
    public static final int MAX_FAILED_ATTEMPTS = 5;
    public static final Duration LOCKOUT_DURATION = Duration.ofMinutes(15);

    private final UserRepository userRepository;
    private final LoginFactorAttemptRepository loginFactorAttemptRepository;
    private final AuditLogPort auditLogPort;

    /**
     * Rejects the login if the account is currently locked (an EXPIRED lock is
     * auto-cleared) or not ACTIVE. Read-only on the passed entity; the expiry
     * auto-clear is delegated to a committed helper. Call after the user is
     * resolved and before any factor is accepted.
     *
     * @throws AccountLockedException    (HTTP 423) while a lockout is in effect
     * @throws AccountNotActiveException (HTTP 403) when status != ACTIVE
     */
    public void enforceLoginAllowed(User user, String email, String ipAddress) {
        if (user.isLocked()) {
            Instant lockedUntil = user.getLockedUntil();
            if (lockedUntil != null && Instant.now().isAfter(lockedUntil)) {
                clearLock(user.getId()); // lock window elapsed → unlock and proceed
            } else {
                log.warn("AUDIT: Login failed — email={}, reason: account_locked, ip={}", email, ipAddress);
                auditLogPort.logAuthenticationFailed(email, ipAddress, "Account locked");
                long remaining = lockedUntil != null
                        ? Math.max(0L, Duration.between(Instant.now(), lockedUntil).getSeconds())
                        : 0L;
                throw new AccountLockedException(remaining);
            }
        }
        if (!user.isActive()) {
            String state = user.isSuspended() ? "SUSPENDED" : "INACTIVE";
            log.warn("AUDIT: Login refused — email={}, reason: account_not_active ({}), ip={}", email, state, ipAddress);
            auditLogPort.logAuthenticationFailed(email, ipAddress, "Account not active: " + state);
            throw new AccountNotActiveException();
        }
    }

    /**
     * Rejects the attempt when THIS factor is currently locked (defect K3).
     * An expired per-factor lock is cleared in its own committed transaction.
     *
     * @throws AccountLockedException (HTTP 423) while the factor lock is active
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void enforceFactorAllowed(UUID userId, AuthMethodType method, String email, String ipAddress) {
        LoginFactorAttempt attempt = loginFactorAttemptRepository
                .findById(LoginFactorAttemptId.of(userId, method.name()))
                .orElse(null);
        if (attempt == null || attempt.getLockedUntil() == null) {
            return;
        }
        if (attempt.isExpiredLock()) {
            attempt.reset();
            loginFactorAttemptRepository.save(attempt);
            log.info("Auth factor auto-unlocked after lockout period — userId={}, method={}", userId, method);
            return;
        }
        long remaining = attempt.remainingLockSeconds();
        log.warn("AUDIT: Login failed — email={}, reason: factor_locked ({}), ip={}", email, method, ipAddress);
        auditLogPort.logAuthenticationFailed(email, ipAddress,
                "Auth method " + method + " locked");
        throw new AccountLockedException(remaining);
    }

    /**
     * Records a failed attempt on the per-(user, factor) strike counter and locks
     * THAT factor at the threshold. Runs in its OWN committed transaction so the
     * increment/lock survives the caller throwing {@code InvalidCredentialsException}
     * (which rolls the caller's transaction back). Path-independent: every failed
     * factor on every login path calls this.
     *
     * @return true if THIS failure triggered the factor lockout
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public boolean recordFailedAttempt(UUID userId, AuthMethodType method, String email, String ipAddress) {
        LoginFactorAttemptId id = LoginFactorAttemptId.of(userId, method.name());
        LoginFactorAttempt attempt = loginFactorAttemptRepository.findById(id)
                .orElseGet(() -> LoginFactorAttempt.builder().id(id).failedAttempts(0).build());
        attempt.incrementFailedAttempts();
        boolean justLocked = false;
        if (attempt.getFailedAttempts() >= MAX_FAILED_ATTEMPTS) {
            attempt.lock(LOCKOUT_DURATION);
            justLocked = true;
            log.warn("AUDIT: Auth factor locked — email={}, method={}, failedAttempts={}, ip={}",
                    email, method, MAX_FAILED_ATTEMPTS, ipAddress);
            auditLogPort.logAuthenticationFailed(email, ipAddress,
                    "Auth method " + method + " locked after " + MAX_FAILED_ATTEMPTS + " failed attempts");
        } else {
            auditLogPort.logAuthenticationFailed(email, ipAddress,
                    "Invalid credential (method " + method + ", attempt "
                            + attempt.getFailedAttempts() + "/" + MAX_FAILED_ATTEMPTS + ")");
        }
        loginFactorAttemptRepository.save(attempt);
        return justLocked;
    }

    /**
     * Clears the strikes for the ONE factor that just succeeded (own committed
     * tx). Other factors' counters are untouched — that is the K3 fix.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordSuccess(UUID userId, AuthMethodType method) {
        LoginFactorAttempt attempt = loginFactorAttemptRepository
                .findById(LoginFactorAttemptId.of(userId, method.name()))
                .orElse(null);
        if (attempt != null && (attempt.getFailedAttempts() > 0 || attempt.getLockedUntil() != null)) {
            attempt.reset();
            loginFactorAttemptRepository.save(attempt);
        }
    }

    /**
     * Clears EVERY factor's strikes — called only when the whole MFA flow has
     * completed (a minted session), never on an intermediate successful factor.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordFlowCompleted(UUID userId) {
        loginFactorAttemptRepository.deleteAllForUser(userId);
    }

    /** Clears an expired legacy account-level lock (own committed tx). */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void clearLock(UUID userId) {
        User user = userRepository.findById(userId).orElse(null);
        if (user != null) {
            user.resetFailedLoginAttempts();
            userRepository.save(user);
            log.info("Account auto-unlocked after lockout period for user: {}", userId);
        }
    }
}
