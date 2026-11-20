package com.fivucsas.identity.application.service;

import com.fivucsas.identity.application.port.output.AuditLogPort;
import com.fivucsas.identity.application.service.transaction.DeferredEffects;
import com.fivucsas.identity.application.service.transaction.TransactionRunner;
import com.fivucsas.identity.domain.exception.AccountLockedException;
import com.fivucsas.identity.domain.exception.AccountNotActiveException;
import com.fivucsas.identity.entity.User;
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
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class LoginAccountStateGuard {

    /** NIST 800-63B online-guessing throttle. */
    public static final int MAX_FAILED_ATTEMPTS = 5;
    public static final Duration LOCKOUT_DURATION = Duration.ofMinutes(15);

    private final UserRepository userRepository;
    private final AuditLogPort auditLogPort;
    private final TransactionRunner transactionRunner;

    /**
     * Rejects the login if the account is currently locked (an EXPIRED lock is
     * auto-cleared) or not ACTIVE. Read-only on the passed entity. Call after the
     * user is resolved and before any factor is accepted, inside the caller's
     * transaction.
     *
     * <p>Its writes go to {@code effects} and run after the caller's transaction has
     * ended (identity-core-api #285): the failure audit row ({@code afterCompletion},
     * so it survives the rollback the exception causes) and the clearing of an
     * expired lock (its own transaction). Written inline, each needed a second
     * pooled connection while the caller still held one.</p>
     *
     * @throws AccountLockedException    (HTTP 423) while a lockout is in effect
     * @throws AccountNotActiveException (HTTP 403) when status != ACTIVE
     */
    public void enforceLoginAllowed(User user, String email, String ipAddress, DeferredEffects effects) {
        if (user.isLocked()) {
            Instant lockedUntil = user.getLockedUntil();
            if (lockedUntil != null && Instant.now().isAfter(lockedUntil)) {
                UUID userId = user.getId();
                effects.afterCompletion(() -> clearLock(userId)); // lock window elapsed: unlock and proceed
            } else {
                log.warn("AUDIT: Login failed — email={}, reason: account_locked, ip={}", email, ipAddress);
                effects.afterCompletion(() -> auditLogPort.logAuthenticationFailed(email, ipAddress, "Account locked"));
                long remaining = lockedUntil != null
                        ? Math.max(0L, Duration.between(Instant.now(), lockedUntil).getSeconds())
                        : 0L;
                throw new AccountLockedException(remaining);
            }
        }
        if (!user.isActive()) {
            String state = user.isSuspended() ? "SUSPENDED" : "INACTIVE";
            log.warn("AUDIT: Login refused — email={}, reason: account_not_active ({}), ip={}", email, state, ipAddress);
            effects.afterCompletion(() -> auditLogPort.logAuthenticationFailed(email, ipAddress,
                    "Account not active: " + state));
            throw new AccountNotActiveException();
        }
    }

    /**
     * Records a failed factor on the per-account strike counter and locks the
     * account at the threshold. Runs in its OWN committed transaction so the
     * increment/lock survives the caller throwing {@code InvalidCredentialsException}
     * (which rolls the caller's transaction back). Path-independent: every failed
     * factor on every login path calls this.
     *
     * @return true if THIS failure triggered the lockout
     */
    public boolean recordFailedAttempt(UUID userId, String email, String ipAddress) {
        // The audit row is written after the strike transaction has ended (#285):
        // written inside it, its REQUIRES_NEW transaction needed a second pooled
        // connection while this one was still held.
        return transactionRunner.inNewTransaction(effects -> {
            User user = userRepository.findById(userId).orElse(null);
            if (user == null) {
                return false;
            }
            user.incrementFailedLoginAttempts();
            boolean justLocked = false;
            String reason;
            if (user.getFailedLoginAttempts() >= MAX_FAILED_ATTEMPTS) {
                user.lockAccount(LOCKOUT_DURATION);
                justLocked = true;
                log.warn("AUDIT: Account locked: email={}, failedAttempts={}, ip={}", email, MAX_FAILED_ATTEMPTS, ipAddress);
                reason = "Account locked after " + MAX_FAILED_ATTEMPTS + " failed attempts";
            } else {
                reason = "Invalid credential (attempt " + user.getFailedLoginAttempts() + "/" + MAX_FAILED_ATTEMPTS + ")";
            }
            effects.afterCompletion(() -> auditLogPort.logAuthenticationFailed(email, ipAddress, reason));
            userRepository.save(user);
            return justLocked;
        });
    }

    /** Resets the strike counter after a successful factor (own committed tx). */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordSuccess(UUID userId) {
        User user = userRepository.findById(userId).orElse(null);
        if (user != null && user.getFailedLoginAttempts() > 0) {
            user.resetFailedLoginAttempts();
            userRepository.save(user);
        }
    }

    /**
     * Clears an expired lock in its own committed transaction. Runs through the
     * {@link TransactionRunner}, not a {@code @Transactional} proxy, because
     * {@link #enforceLoginAllowed} calls it on this instance.
     */
    public void clearLock(UUID userId) {
        transactionRunner.inNewTransaction(effects -> {
            User user = userRepository.findById(userId).orElse(null);
            if (user != null) {
                user.resetFailedLoginAttempts();
                userRepository.save(user);
                log.info("Account auto-unlocked after lockout period for user: {}", userId);
            }
            return null;
        });
    }
}
