package com.fivucsas.identity.application.service;

import com.fivucsas.identity.application.port.output.AuditLogPort;
import com.fivucsas.identity.application.service.transaction.DeferredEffects;
import com.fivucsas.identity.application.service.transaction.TransactionRunner;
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
 *
 * <p><b>CONCURRENCY (review F1/F2, 2026-11-30).</b> All counter mutations are
 * single atomic SQL statements in {@link LoginFactorAttemptRepository}
 * ({@code INSERT … ON CONFLICT DO UPDATE}, plain conditional {@code UPDATE}).
 * The guard never does a JPA read-modify-write, so parallel failures each
 * count, concurrent first failures cannot collide on the primary key, and a
 * reset cannot overwrite a strike recorded by a concurrent request.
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
     * Rejects the attempt when THIS factor is currently locked (defect K3), reading
     * inside the caller's transaction.
     *
     * <p>Its writes go to {@code effects} and run after the caller's transaction has
     * ended (identity-core-api #285): the failure audit row ({@code afterCompletion},
     * so it survives the rollback the exception causes) and the clearing of an
     * expired lock (its own transaction). Written inline, each needed a second
     * pooled connection while the caller still held one.</p>
     *
     * @throws AccountLockedException (HTTP 423) while the factor lock is active
     */
    public void enforceFactorAllowed(UUID userId, AuthMethodType method, String email, String ipAddress,
                                     DeferredEffects effects) {
        LoginFactorAttempt attempt = loginFactorAttemptRepository
                .findById(LoginFactorAttemptId.of(userId, method.name()))
                .orElse(null);
        if (attempt == null || attempt.getLockedUntil() == null) {
            return;
        }
        if (attempt.isExpiredLock()) {
            effects.afterCompletion(() -> clearExpiredFactorLock(userId, method));
            return;
        }
        long remaining = attempt.remainingLockSeconds();
        log.warn("AUDIT: Login failed: email={}, reason: factor_locked ({}), ip={}", email, method, ipAddress);
        effects.afterCompletion(() -> auditLogPort.logAuthenticationFailed(email, ipAddress,
                "Auth method " + method + " locked"));
        throw new AccountLockedException(remaining);
    }

    /**
     * Records a failed attempt on the per-(user, factor) strike counter and locks
     * THAT factor at the threshold. Runs in its OWN committed transaction so the
     * increment/lock survives the caller throwing {@code InvalidCredentialsException}
     * (which rolls the caller's transaction back). Path-independent: every failed
     * factor on every login path calls this.
     *
     * <p>The audit row is written after the strike transaction has ended (#285):
     * written inside it, its {@code REQUIRES_NEW} transaction needed a second pooled
     * connection while this one was still held.</p>
     *
     * @return true if THIS failure triggered the factor lockout
     */
    public boolean recordFailedAttempt(UUID userId, AuthMethodType method, String email, String ipAddress) {
        return transactionRunner.inNewTransaction(effects -> {
            LoginFactorAttemptId id = LoginFactorAttemptId.of(userId, method.name());

            // ONE atomic statement: increment + lock. The row stays locked by this
            // statement until this transaction commits, so the read below is the
            // serialised value: no lost update (F1), and two concurrent first
            // failures cannot collide on the PK (F2).
            loginFactorAttemptRepository.incrementAndLock(
                    userId, method.name(), MAX_FAILED_ATTEMPTS, Instant.now().plus(LOCKOUT_DURATION));

            LoginFactorAttempt attempt = loginFactorAttemptRepository.findById(id).orElse(null);
            int failedAttempts = attempt == null ? 1 : attempt.getFailedAttempts();
            boolean justLocked = attempt != null && failedAttempts >= MAX_FAILED_ATTEMPTS;
            String reason;
            if (justLocked) {
                log.warn("AUDIT: Auth factor locked: email={}, method={}, failedAttempts={}, ip={}",
                        email, method, failedAttempts, ipAddress);
                reason = "Auth method " + method + " locked after " + MAX_FAILED_ATTEMPTS + " failed attempts";
            } else {
                reason = "Invalid credential (method " + method + ", attempt "
                        + failedAttempts + "/" + MAX_FAILED_ATTEMPTS + ")";
            }
            effects.afterCompletion(() -> auditLogPort.logAuthenticationFailed(email, ipAddress, reason));
            return justLocked;
        });
    }

    /**
     * Reserves ONE verification attempt on this factor atomically inside the
     * caller's transaction (the MFA step's first transaction, under the session
     * row lock, before any remote call). The reservation is counted as a strike at
     * once, so parallel wrong tries cannot all read the old count, and a crash or
     * timeout can never hand out a free guess. The lock is armed when the count
     * reaches {@link #MAX_FAILED_ATTEMPTS}.
     *
     * <p>A success or a technical failure where no guess was judged gives the
     * reservation back through {@link #releaseAttempt}; a judged wrong guess keeps
     * it as its strike ({@link #recordReservedFailure} only audits it).</p>
     *
     * @throws AccountLockedException (HTTP 423) when the factor is already locked
     *                                by a concurrent request
     */
    public void reserveAttempt(UUID userId, AuthMethodType method, String email, String ipAddress,
                               DeferredEffects effects) {
        int reserved = loginFactorAttemptRepository.reserveAttempt(
                userId, method.name(), MAX_FAILED_ATTEMPTS, Instant.now().plus(LOCKOUT_DURATION));
        // The native upsert bypassed the persistence context: refresh this row so
        // the 423 remaining time and the audit attempt count are never stale.
        loginFactorAttemptRepository.refreshAttemptCounters(userId, method.name());
        if (reserved == 1) {
            return;
        }
        long remaining = loginFactorAttemptRepository.findById(LoginFactorAttemptId.of(userId, method.name()))
                .map(LoginFactorAttempt::remainingLockSeconds)
                .orElse(LOCKOUT_DURATION.getSeconds());
        log.warn("AUDIT: Login failed: email={}, reason: factor_locked ({}), ip={}", email, method, ipAddress);
        effects.afterCompletion(() -> auditLogPort.logAuthenticationFailed(email, ipAddress,
                "Auth method " + method + " locked"));
        throw new AccountLockedException(remaining);
    }

    /**
     * Gives a reserved attempt back (a proven success or a technical failure
     * where no guess was judged). Runs in the caller's transaction when one is
     * open, otherwise in its own short transaction; a plain conditional UPDATE,
     * so it can never erase a strike recorded by another request.
     */
    public void releaseAttempt(UUID userId, AuthMethodType method) {
        transactionRunner.inTransaction(effects -> {
            loginFactorAttemptRepository.releaseAttempt(userId, method.name(), MAX_FAILED_ATTEMPTS);
            loginFactorAttemptRepository.refreshAttemptCounters(userId, method.name());
            return null;
        });
    }

    /**
     * Confirms a reserved attempt as a judged failure. The strike is already
     * counted by {@link #reserveAttempt}, so this only reads the current count
     * for the audit row and reports whether the factor is now locked. Read inside
     * the caller's transaction; the audit row runs after it ended.
     */
    public boolean recordReservedFailure(UUID userId, AuthMethodType method, String email, String ipAddress,
                                         DeferredEffects effects) {
        loginFactorAttemptRepository.refreshAttemptCounters(userId, method.name());
        LoginFactorAttempt attempt = loginFactorAttemptRepository
                .findById(LoginFactorAttemptId.of(userId, method.name()))
                .orElse(null);
        int failedAttempts = attempt == null ? 1 : attempt.getFailedAttempts();
        boolean justLocked = attempt != null && failedAttempts >= MAX_FAILED_ATTEMPTS
                && attempt.getLockedUntil() != null;
        String reason;
        if (justLocked) {
            log.warn("AUDIT: Auth factor locked: email={}, method={}, failedAttempts={}, ip={}",
                    email, method, failedAttempts, ipAddress);
            reason = "Auth method " + method + " locked after " + MAX_FAILED_ATTEMPTS + " failed attempts";
        } else {
            reason = "Invalid credential (method " + method + ", attempt "
                    + failedAttempts + "/" + MAX_FAILED_ATTEMPTS + ")";
        }
        effects.afterCompletion(() -> auditLogPort.logAuthenticationFailed(email, ipAddress, reason));
        return justLocked;
    }

    /**
     * Clears the strikes for the ONE factor that just succeeded (own committed
     * tx). Other factors' counters are untouched; that is the K3 fix.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordSuccess(UUID userId, AuthMethodType method) {
        // Plain conditional UPDATE: cannot overwrite a strike recorded by a
        // concurrent failure the way a stale JPA merge would (F2).
        loginFactorAttemptRepository.resetFactor(userId, method.name());
    }

    /**
     * Clears ONLY the PASSWORD factor's strikes/lock after a successful
     * self-service password reset (review F3).
     *
     * <p>A mailbox-controlled password reset is no proof of any biometric or
     * possession factor, so it must NOT release an active FACE (or other
     * non-password) lock; otherwise a reset would hand out a fresh 5-attempt
     * FACE loop. Locks auto-expire after {@link #LOCKOUT_DURATION} anyway, so
     * clearing only PASSWORD costs the legitimate user nothing.
     *
     * <p>Deliberately NOT {@code REQUIRES_NEW}: it joins the caller's reset
     * transaction, so the clear rolls back together with a failed reset.
     */
    public void recordPasswordReset(UUID userId) {
        loginFactorAttemptRepository.resetFactor(userId, AuthMethodType.PASSWORD.name());
    }

    /**
     * Clears EVERY factor's strikes; called only when the whole MFA flow has
     * completed (a minted session), never on an intermediate successful factor.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordFlowCompleted(UUID userId) {
        loginFactorAttemptRepository.deleteAllForUser(userId);
    }

    /**
     * Clears an elapsed per-factor lock in its own committed transaction. Conditional
     * on the database clock, so a lock re-armed concurrently is not dropped.
     */
    private void clearExpiredFactorLock(UUID userId, AuthMethodType method) {
        transactionRunner.inNewTransaction(effects ->
                loginFactorAttemptRepository.clearExpiredFactorLock(userId, method.name()));
        log.info("Auth factor auto-unlocked after lockout period: userId={}, method={}", userId, method);
    }

    /**
     * Clears an expired legacy account-level lock in its own committed transaction.
     * Runs through the {@link TransactionRunner}, not a {@code @Transactional}
     * proxy, because {@link #enforceLoginAllowed} calls it on this instance.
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
