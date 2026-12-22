package com.fivucsas.identity.application.service;

import com.fivucsas.identity.application.port.output.AuditLogPort;
import com.fivucsas.identity.application.service.transaction.TrackingTransactionManager;
import com.fivucsas.identity.application.service.transaction.TransactionRunner;
import com.fivucsas.identity.domain.exception.AccountLockedException;
import com.fivucsas.identity.domain.model.auth.AuthMethodType;
import com.fivucsas.identity.entity.LoginFactorAttempt;
import com.fivucsas.identity.entity.LoginFactorAttemptId;
import com.fivucsas.identity.entity.User;
import com.fivucsas.identity.entity.UserStatus;
import com.fivucsas.identity.repository.LoginFactorAttemptRepository;
import com.fivucsas.identity.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Defect K3 — the 5-attempt lockout must be per (user, AuthMethodType):
 * a password success must not reset FACE strikes, FACE must lock on its own
 * 5th failure, and every counter is cleared only when the whole flow completes.
 *
 * <p>Review F1/F2/F3 (2026-11-30): the guard now drives the repository through
 * single-statement native writes ({@code incrementAndLock}, {@code resetFactor},
 * {@code clearExpiredFactorLock}). This in-memory fake mirrors those atomic
 * semantics; the actual SQL shape is pinned by
 * {@code LoginFactorAttemptRepositoryQueryTest}.
 */
@ExtendWith(MockitoExtension.class)
class LoginAccountStateGuardTest {

    private static final String EMAIL = "user@example.com";
    private static final String IP = "127.0.0.1";

    @Mock private UserRepository userRepository;
    @Mock private LoginFactorAttemptRepository loginFactorAttemptRepository;
    @Mock private AuditLogPort auditLogPort;

    private final TrackingTransactionManager transactionManager = new TrackingTransactionManager();
    private final TransactionRunner transactionRunner = new TransactionRunner(transactionManager);
    private LoginAccountStateGuard guard;
    private final Map<LoginFactorAttemptId, Counters> store = new HashMap<>();
    private final UUID userId = UUID.randomUUID();

    /** Mutable row state standing in for the database row. */
    private static final class Counters {
        private int failed;
        private Instant lockedUntil;
    }

    @BeforeEach
    void setUp() {
        guard = new LoginAccountStateGuard(userRepository, loginFactorAttemptRepository, auditLogPort,
                transactionRunner);

        // INSERT … ON CONFLICT DO UPDATE: one serialised +1, lock in the same step.
        lenient().when(loginFactorAttemptRepository.incrementAndLock(
                        any(), anyString(), anyInt(), any(Instant.class)))
                .thenAnswer(inv -> {
                    LoginFactorAttemptId id = LoginFactorAttemptId.of(inv.getArgument(0), inv.getArgument(1));
                    int maxAttempts = inv.getArgument(2);
                    Instant lockUntil = inv.getArgument(3);
                    Counters counters = store.computeIfAbsent(id, key -> new Counters());
                    boolean elapsedLock = counters.lockedUntil != null
                            && !counters.lockedUntil.isAfter(Instant.now());
                    if (elapsedLock) {
                        counters.failed = 1;
                        counters.lockedUntil = maxAttempts <= 1 ? lockUntil : null;
                    } else {
                        counters.failed++;
                        if (counters.failed >= maxAttempts) {
                            counters.lockedUntil = lockUntil;
                        }
                    }
                    return 1;
                });

        // Reservation upsert: atomic +1 only when the factor is not locked.
        lenient().when(loginFactorAttemptRepository.reserveAttempt(
                        any(), anyString(), anyInt(), any(Instant.class)))
                .thenAnswer(inv -> {
                    LoginFactorAttemptId id = LoginFactorAttemptId.of(inv.getArgument(0), inv.getArgument(1));
                    int maxAttempts = inv.getArgument(2);
                    Instant lockUntil = inv.getArgument(3);
                    Counters counters = store.computeIfAbsent(id, key -> new Counters());
                    boolean elapsedLock = counters.lockedUntil != null
                            && !counters.lockedUntil.isAfter(Instant.now());
                    if (counters.lockedUntil != null && !elapsedLock) {
                        return 0;
                    }
                    if (elapsedLock) {
                        counters.failed = 1;
                        counters.lockedUntil = maxAttempts <= 1 ? lockUntil : null;
                    } else {
                        counters.failed++;
                        if (counters.failed >= maxAttempts) {
                            counters.lockedUntil = lockUntil;
                        }
                    }
                    return 1;
                });

        lenient().when(loginFactorAttemptRepository.releaseAttempt(any(), anyString(), anyInt()))
                .thenAnswer(inv -> {
                    Counters counters = store.get(
                            LoginFactorAttemptId.of(inv.getArgument(0), inv.getArgument(1)));
                    int maxAttempts = inv.getArgument(2);
                    if (counters == null || counters.failed <= 0) {
                        return 0;
                    }
                    counters.failed--;
                    if (counters.lockedUntil != null && counters.failed < maxAttempts) {
                        counters.lockedUntil = null;
                    }
                    return 1;
                });

        lenient().when(loginFactorAttemptRepository.findById(any())).thenAnswer(inv -> {
            LoginFactorAttemptId id = inv.getArgument(0);
            Counters counters = store.get(id);
            if (counters == null) {
                return Optional.empty();
            }
            return Optional.of(LoginFactorAttempt.builder()
                    .id(id)
                    .failedAttempts(counters.failed)
                    .lockedUntil(counters.lockedUntil)
                    .build());
        });

        // Plain conditional UPDATE: single statement, no stale read-modify-write.
        lenient().when(loginFactorAttemptRepository.resetFactor(any(), anyString())).thenAnswer(inv -> {
            Counters counters = store.get(
                    LoginFactorAttemptId.of(inv.getArgument(0), inv.getArgument(1)));
            if (counters == null) {
                return 0;
            }
            counters.failed = 0;
            counters.lockedUntil = null;
            return 1;
        });

        lenient().when(loginFactorAttemptRepository.clearExpiredFactorLock(any(), anyString()))
                .thenAnswer(inv -> {
                    Counters counters = store.get(
                            LoginFactorAttemptId.of(inv.getArgument(0), inv.getArgument(1)));
                    if (counters == null || counters.lockedUntil == null
                            || counters.lockedUntil.isAfter(Instant.now())) {
                        return 0;
                    }
                    counters.failed = 0;
                    counters.lockedUntil = null;
                    return 1;
                });

        lenient().when(loginFactorAttemptRepository.deleteAllForUser(any())).thenAnswer(inv -> {
            store.clear();
            return 1;
        });
    }

    @Test
    @DisplayName("4 FACE failures + a password success leave the FACE counter at 4; the 5th FACE failure locks FACE")
    void passwordSuccessDoesNotResetFaceStrikes() {
        for (int i = 1; i <= 4; i++) {
            boolean lockedOnThisAttempt = guard.recordFailedAttempt(
                    userId, AuthMethodType.FACE, EMAIL, IP);
            assertThat(lockedOnThisAttempt).isFalse();
        }
        assertThat(faceAttempt().getFailedAttempts()).isEqualTo(4);

        // Password re-entry/success must NOT clear the FACE strikes.
        guard.recordSuccess(userId, AuthMethodType.PASSWORD);

        assertThat(faceAttempt().getFailedAttempts())
                .as("a password success must not reset FACE strikes (K3)")
                .isEqualTo(4);
        assertThat(faceAttempt().isLocked()).isFalse();

        // The 5th FACE failure is still the 5th, not a fresh 1st.
        boolean justLocked = guard.recordFailedAttempt(userId, AuthMethodType.FACE, EMAIL, IP);

        assertThat(justLocked).isTrue();
        assertThat(faceAttempt().getFailedAttempts()).isEqualTo(5);
        assertThat(faceAttempt().isLocked()).isTrue();
    }

    @Test
    @DisplayName("A locked FACE blocks only FACE — other factors stay usable")
    void faceLockIsScopedToFaceOnly() {
        for (int i = 0; i < LoginAccountStateGuard.MAX_FAILED_ATTEMPTS; i++) {
            guard.recordFailedAttempt(userId, AuthMethodType.FACE, EMAIL, IP);
        }
        assertThat(faceAttempt().isLocked()).isTrue();

        assertThatThrownBy(() -> enforceFactor(AuthMethodType.FACE))
                .isInstanceOf(AccountLockedException.class);

        // Not locked for TOTP and PASSWORD, so the user can still complete MFA.
        assertThatCode(() -> enforceFactor(AuthMethodType.TOTP))
                .doesNotThrowAnyException();
        assertThatCode(() -> enforceFactor(AuthMethodType.PASSWORD))
                .doesNotThrowAnyException();
    }

    @Test
    @DisplayName("A successful factor resets only that factor's counter via one conditional UPDATE")
    void factorSuccessResetsOnlyItsOwnCounter() {
        guard.recordFailedAttempt(userId, AuthMethodType.FACE, EMAIL, IP);
        guard.recordFailedAttempt(userId, AuthMethodType.FACE, EMAIL, IP);
        guard.recordFailedAttempt(userId, AuthMethodType.TOTP, EMAIL, IP);

        guard.recordSuccess(userId, AuthMethodType.FACE);

        verify(loginFactorAttemptRepository).resetFactor(userId, AuthMethodType.FACE.name());
        assertThat(faceAttempt().getFailedAttempts()).isZero();
        Counters totp = store.get(LoginFactorAttemptId.of(userId, AuthMethodType.TOTP.name()));
        assertThat(totp).isNotNull();
        assertThat(totp.failed).isEqualTo(1);
    }

    @Test
    @DisplayName("Completing the whole MFA flow clears every factor's strikes")
    void flowCompletionClearsAllFactors() {
        guard.recordFailedAttempt(userId, AuthMethodType.FACE, EMAIL, IP);

        guard.recordFlowCompleted(userId);

        verify(loginFactorAttemptRepository).deleteAllForUser(userId);
        assertThat(store).isEmpty();
    }

    @Test
    @DisplayName("F3: a password reset clears PASSWORD strikes only — an active FACE lock survives")
    void passwordResetDoesNotClearFaceLock() {
        for (int i = 0; i < LoginAccountStateGuard.MAX_FAILED_ATTEMPTS; i++) {
            guard.recordFailedAttempt(userId, AuthMethodType.PASSWORD, EMAIL, IP);
            guard.recordFailedAttempt(userId, AuthMethodType.FACE, EMAIL, IP);
        }
        assertThat(store.get(LoginFactorAttemptId.of(userId, AuthMethodType.PASSWORD.name())).lockedUntil)
                .isNotNull();
        assertThat(faceAttempt().isLocked()).isTrue();

        guard.recordPasswordReset(userId);

        verify(loginFactorAttemptRepository).resetFactor(userId, AuthMethodType.PASSWORD.name());
        assertThat(store.get(LoginFactorAttemptId.of(userId, AuthMethodType.PASSWORD.name())).failed)
                .as("PASSWORD strikes are cleared by a reset")
                .isZero();
        assertThat(faceAttempt().isLocked())
                .as("a mailbox-controlled password reset must not release a FACE lock")
                .isTrue();
        assertThat(faceAttempt().getFailedAttempts()).isEqualTo(LoginAccountStateGuard.MAX_FAILED_ATTEMPTS);

        assertThatThrownBy(() -> enforceFactor(AuthMethodType.FACE))
                .as("FACE is still locked after a password reset")
                .isInstanceOf(AccountLockedException.class);
        assertThatCode(() -> enforceFactor(AuthMethodType.PASSWORD))
                .doesNotThrowAnyException();
    }

    @Test
    @DisplayName("An elapsed lock is cleared by a conditional UPDATE and the factor is usable again")
    void expiredLockIsCleared() {
        LoginFactorAttemptId faceId = LoginFactorAttemptId.of(userId, AuthMethodType.FACE.name());
        Counters counters = new Counters();
        counters.failed = LoginAccountStateGuard.MAX_FAILED_ATTEMPTS;
        counters.lockedUntil = Instant.now().minusSeconds(1);
        store.put(faceId, counters);

        assertThatCode(() -> enforceFactor(AuthMethodType.FACE))
                .doesNotThrowAnyException();
        verify(loginFactorAttemptRepository).clearExpiredFactorLock(userId, AuthMethodType.FACE.name());
        assertThat(counters.lockedUntil).isNull();
        assertThat(counters.failed).isZero();
    }

    @Test
    void recordFailedAttempt_WhenBelowThreshold_ShouldCommitTheStrikeThenAuditWithNoTransactionOpen() {
        List<Integer> openWhileAuditing = new ArrayList<>();
        doAnswer(invocation -> {
            openWhileAuditing.add(transactionManager.openTransactions());
            return null;
        }).when(auditLogPort).logAuthenticationFailed(any(), any(), any());

        boolean justLocked = guard.recordFailedAttempt(userId, AuthMethodType.PASSWORD, EMAIL, IP);

        assertThat(justLocked).isFalse();
        assertThat(openWhileAuditing).containsExactly(0);
        assertThat(transactionManager.events()).containsExactly("begin", "commit");
        verify(auditLogPort).logAuthenticationFailed(EMAIL, IP,
                "Invalid credential (method PASSWORD, attempt 1/" + LoginAccountStateGuard.MAX_FAILED_ATTEMPTS + ")");
    }

    @Test
    void recordFailedAttempt_WhenThresholdReached_ShouldLockTheFactorAndAuditTheLock() {
        for (int i = 1; i < LoginAccountStateGuard.MAX_FAILED_ATTEMPTS; i++) {
            guard.recordFailedAttempt(userId, AuthMethodType.FACE, EMAIL, IP);
        }

        boolean justLocked = guard.recordFailedAttempt(userId, AuthMethodType.FACE, EMAIL, IP);

        assertThat(justLocked).isTrue();
        assertThat(faceAttempt().isLocked()).isTrue();
        verify(auditLogPort).logAuthenticationFailed(EMAIL, IP,
                "Auth method FACE locked after " + LoginAccountStateGuard.MAX_FAILED_ATTEMPTS + " failed attempts");
    }

    @Test
    void enforceFactorAllowed_WhenLockedInsideCallerTransaction_ShouldThrowAndAuditAfterTheCallerTransaction() {
        for (int i = 0; i < LoginAccountStateGuard.MAX_FAILED_ATTEMPTS; i++) {
            guard.recordFailedAttempt(userId, AuthMethodType.PASSWORD, EMAIL, IP);
        }
        transactionManager.events().clear();
        List<Integer> openWhileAuditing = new ArrayList<>();
        doAnswer(invocation -> {
            openWhileAuditing.add(transactionManager.openTransactions());
            return null;
        }).when(auditLogPort).logAuthenticationFailed(any(), any(), any());

        assertThatThrownBy(() -> transactionRunner.inTransaction(effects -> {
            guard.enforceFactorAllowed(userId, AuthMethodType.PASSWORD, EMAIL, IP, effects);
            return null;
        })).isInstanceOf(AccountLockedException.class);

        assertThat(transactionManager.events()).containsExactly("begin", "rollback");
        assertThat(openWhileAuditing).containsExactly(0);
        verify(auditLogPort).logAuthenticationFailed(EMAIL, IP, "Auth method PASSWORD locked");
    }

    @Test
    void enforceFactorAllowed_WhenLockExpiredInsideCallerTransaction_ShouldClearItInItsOwnTransactionAfterwards() {
        LoginFactorAttemptId passwordId = LoginFactorAttemptId.of(userId, AuthMethodType.PASSWORD.name());
        Counters counters = new Counters();
        counters.failed = LoginAccountStateGuard.MAX_FAILED_ATTEMPTS;
        counters.lockedUntil = Instant.now().minusSeconds(1);
        store.put(passwordId, counters);
        List<Integer> openWhileClearing = new ArrayList<>();
        doAnswer(invocation -> {
            openWhileClearing.add(transactionManager.openTransactions());
            counters.failed = 0;
            counters.lockedUntil = null;
            return 1;
        }).when(loginFactorAttemptRepository).clearExpiredFactorLock(userId, AuthMethodType.PASSWORD.name());

        transactionRunner.inTransaction(effects -> {
            guard.enforceFactorAllowed(userId, AuthMethodType.PASSWORD, EMAIL, IP, effects);
            verify(loginFactorAttemptRepository, never()).clearExpiredFactorLock(any(), anyString());
            return null;
        });

        assertThat(openWhileClearing).containsExactly(1);
        assertThat(transactionManager.events()).containsExactly("begin", "commit", "begin", "commit");
        assertThat(counters.lockedUntil).isNull();
        assertThat(counters.failed).isZero();
    }

    @Test
    void enforceFactorAllowed_WhenLockExpiredAndTheCallerRollsBack_ShouldStillClearItSoTheNextFailureIsTheFirst() {
        Counters counters = new Counters();
        counters.failed = LoginAccountStateGuard.MAX_FAILED_ATTEMPTS;
        counters.lockedUntil = Instant.now().minusSeconds(1);
        store.put(LoginFactorAttemptId.of(userId, AuthMethodType.PASSWORD.name()), counters);

        assertThatThrownBy(() -> transactionRunner.inTransaction(effects -> {
            guard.enforceFactorAllowed(userId, AuthMethodType.PASSWORD, EMAIL, IP, effects);
            throw new IllegalStateException("wrong password");
        })).isInstanceOf(IllegalStateException.class);

        verify(loginFactorAttemptRepository).clearExpiredFactorLock(userId, AuthMethodType.PASSWORD.name());
        boolean justLocked = guard.recordFailedAttempt(userId, AuthMethodType.PASSWORD, EMAIL, IP);
        assertThat(justLocked).isFalse();
        assertThat(counters.failed).isEqualTo(1);
        assertThat(counters.lockedUntil).isNull();
    }

    @Test
    void recordFailedAttempt_WhenAnElapsedLockWasNeverCleared_ShouldCountTheFailureAsTheFirst() {
        Counters counters = new Counters();
        counters.failed = LoginAccountStateGuard.MAX_FAILED_ATTEMPTS;
        counters.lockedUntil = Instant.now().minusSeconds(1);
        store.put(LoginFactorAttemptId.of(userId, AuthMethodType.PASSWORD.name()), counters);

        boolean justLocked = guard.recordFailedAttempt(userId, AuthMethodType.PASSWORD, EMAIL, IP);

        assertThat(justLocked).isFalse();
        assertThat(counters.failed).isEqualTo(1);
        assertThat(counters.lockedUntil).isNull();
    }

    @Test
    @DisplayName("reserveAttempt counts the attempt at once, locks on the last allowed one, and refuses the next")
    void reserveAttemptIsAtomicAndLocksAtTheLimit() {
        transactionRunner.inTransaction(effects -> {
            for (int i = 0; i < LoginAccountStateGuard.MAX_FAILED_ATTEMPTS; i++) {
                guard.reserveAttempt(userId, AuthMethodType.FACE, EMAIL, IP, effects);
            }
            return null;
        });

        assertThat(faceAttempt().getFailedAttempts()).isEqualTo(LoginAccountStateGuard.MAX_FAILED_ATTEMPTS);
        assertThat(faceAttempt().isLocked()).isTrue();
        verify(loginFactorAttemptRepository, org.mockito.Mockito.times(LoginAccountStateGuard.MAX_FAILED_ATTEMPTS))
                .refreshAttemptCounters(userId, AuthMethodType.FACE.name());

        assertThatThrownBy(() -> transactionRunner.inTransaction(effects -> {
            guard.reserveAttempt(userId, AuthMethodType.FACE, EMAIL, IP, effects);
            return null;
        })).isInstanceOf(AccountLockedException.class);

        assertThat(faceAttempt().getFailedAttempts()).isEqualTo(LoginAccountStateGuard.MAX_FAILED_ATTEMPTS);
    }

    @Test
    @DisplayName("releaseAttempt gives one reservation back and clears a lock armed by that reservation")
    void releaseAttemptGivesBackAndClearsOwnLock() {
        transactionRunner.inTransaction(effects -> {
            for (int i = 0; i < LoginAccountStateGuard.MAX_FAILED_ATTEMPTS; i++) {
                guard.reserveAttempt(userId, AuthMethodType.FACE, EMAIL, IP, effects);
            }
            return null;
        });
        assertThat(faceAttempt().isLocked()).isTrue();

        guard.releaseAttempt(userId, AuthMethodType.FACE);

        assertThat(faceAttempt().getFailedAttempts())
                .isEqualTo(LoginAccountStateGuard.MAX_FAILED_ATTEMPTS - 1);
        assertThat(faceAttempt().isLocked()).isFalse();
    }

    @Test
    @DisplayName("recordReservedFailure confirms the reservation without incrementing again")
    void recordReservedFailureDoesNotDoubleCount() {
        transactionRunner.inTransaction(effects -> {
            guard.reserveAttempt(userId, AuthMethodType.FACE, EMAIL, IP, effects);
            guard.recordReservedFailure(userId, AuthMethodType.FACE, EMAIL, IP, effects);
            return null;
        });

        assertThat(faceAttempt().getFailedAttempts()).isEqualTo(1);
        verify(auditLogPort).logAuthenticationFailed(EMAIL, IP,
                "Invalid credential (method FACE, attempt 1/" + LoginAccountStateGuard.MAX_FAILED_ATTEMPTS + ")");
    }

    /** Runs the per-factor check inside a caller transaction, as both login paths do. */
    private void enforceFactor(AuthMethodType method) {
        transactionRunner.inTransaction(effects -> {
            guard.enforceFactorAllowed(userId, method, EMAIL, IP, effects);
            return null;
        });
    }

    @Test
    void enforceLoginAllowed_WhenAccountIsLocked_ShouldAuditAfterTheCallersTransactionEnded() {
        User user = activeUser();
        user.lockAccount(LoginAccountStateGuard.LOCKOUT_DURATION);
        List<Integer> openWhileAuditing = new ArrayList<>();
        doAnswer(invocation -> {
            openWhileAuditing.add(transactionManager.openTransactions());
            return null;
        }).when(auditLogPort).logAuthenticationFailed(any(), any(), any());

        assertThatThrownBy(() -> transactionRunner.inTransaction(effects -> {
            guard.enforceLoginAllowed(user, EMAIL, IP, effects);
            return null;
        })).isInstanceOf(AccountLockedException.class);

        assertThat(openWhileAuditing).containsExactly(0);
        assertThat(transactionManager.events()).containsExactly("begin", "rollback");
        verify(auditLogPort).logAuthenticationFailed(EMAIL, IP, "Account locked");
    }

    @Test
    void enforceLoginAllowed_WhenLockExpired_ShouldClearItInItsOwnTransactionAfterTheCallersEnded() {
        User user = activeUser();
        user.lockAccount(java.time.Duration.ofMinutes(-1));
        for (int i = 0; i < 3; i++) {
            user.incrementFailedLoginAttempts();
        }
        when(userRepository.findById(user.getId())).thenReturn(Optional.of(user));
        List<String> savedState = new ArrayList<>();
        when(userRepository.save(user)).thenAnswer(invocation -> {
            savedState.add("locked=" + user.isLocked() + ", failed=" + user.getFailedLoginAttempts()
                    + ", events=" + transactionManager.events());
            return user;
        });

        transactionRunner.inTransaction(effects -> {
            guard.enforceLoginAllowed(user, EMAIL, IP, effects);
            return null;
        });

        assertThat(savedState).containsExactly("locked=false, failed=0, events=[begin, commit, begin]");
        assertThat(transactionManager.events()).containsExactly("begin", "commit", "begin", "commit");
    }

    @Test
    void enforceLoginAllowed_WhenAccountIsSuspended_ShouldAuditAfterTheCallersTransactionEnded() {
        User suspended = User.builder().id(UUID.randomUUID()).email("s@example.com")
                .firstName("A").lastName("B").status(UserStatus.SUSPENDED).failedLoginAttempts(0).build();
        List<Integer> openWhileAuditing = new ArrayList<>();
        doAnswer(invocation -> {
            openWhileAuditing.add(transactionManager.openTransactions());
            return null;
        }).when(auditLogPort).logAuthenticationFailed(any(), any(), any());

        assertThatThrownBy(() -> transactionRunner.inTransaction(effects -> {
            guard.enforceLoginAllowed(suspended, "s@example.com", IP, effects);
            return null;
        })).isInstanceOf(com.fivucsas.identity.domain.exception.AccountNotActiveException.class);

        assertThat(openWhileAuditing).containsExactly(0);
        verify(auditLogPort).logAuthenticationFailed("s@example.com", IP, "Account not active: SUSPENDED");
    }

    private User activeUser() {
        return User.builder().id(UUID.randomUUID()).email(EMAIL)
                .firstName("A").lastName("B").status(UserStatus.ACTIVE).failedLoginAttempts(0).build();
    }

    private LoginFactorAttempt faceAttempt() {
        Counters counters = store.get(LoginFactorAttemptId.of(userId, AuthMethodType.FACE.name()));
        assertThat(counters).as("FACE strike row must exist").isNotNull();
        return LoginFactorAttempt.builder()
                .id(LoginFactorAttemptId.of(userId, AuthMethodType.FACE.name()))
                .failedAttempts(counters.failed)
                .lockedUntil(counters.lockedUntil)
                .build();
    }
}