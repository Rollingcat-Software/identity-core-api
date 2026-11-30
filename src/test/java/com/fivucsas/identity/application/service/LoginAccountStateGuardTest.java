package com.fivucsas.identity.application.service;

import com.fivucsas.identity.application.port.output.AuditLogPort;
import com.fivucsas.identity.domain.exception.AccountLockedException;
import com.fivucsas.identity.domain.model.auth.AuthMethodType;
import com.fivucsas.identity.entity.LoginFactorAttempt;
import com.fivucsas.identity.entity.LoginFactorAttemptId;
import com.fivucsas.identity.repository.LoginFactorAttemptRepository;
import com.fivucsas.identity.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.verify;

/**
 * Defect K3 — the 5-attempt lockout must be per (user, AuthMethodType):
 * a password success must not reset FACE strikes, FACE must lock on its own
 * 5th failure, and every counter is cleared only when the whole flow completes.
 */
@ExtendWith(MockitoExtension.class)
class LoginAccountStateGuardTest {

    private static final String EMAIL = "user@example.com";
    private static final String IP = "127.0.0.1";

    @Mock private UserRepository userRepository;
    @Mock private LoginFactorAttemptRepository loginFactorAttemptRepository;
    @Mock private AuditLogPort auditLogPort;

    private LoginAccountStateGuard guard;
    private final Map<LoginFactorAttemptId, LoginFactorAttempt> store = new HashMap<>();
    private final UUID userId = UUID.randomUUID();

    @BeforeEach
    void setUp() {
        guard = new LoginAccountStateGuard(userRepository, loginFactorAttemptRepository, auditLogPort);
        lenient().when(loginFactorAttemptRepository.findById(any()))
                .thenAnswer(inv -> Optional.ofNullable(store.get(inv.getArgument(0))));
        lenient().when(loginFactorAttemptRepository.save(any(LoginFactorAttempt.class)))
                .thenAnswer(inv -> {
                    LoginFactorAttempt attempt = inv.getArgument(0);
                    store.put(attempt.getId(), attempt);
                    return attempt;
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

        assertThatThrownBy(() -> guard.enforceFactorAllowed(userId, AuthMethodType.FACE, EMAIL, IP))
                .isInstanceOf(AccountLockedException.class);

        // Not locked for TOTP and PASSWORD, so the user can still complete MFA.
        assertThatCode(() -> guard.enforceFactorAllowed(userId, AuthMethodType.TOTP, EMAIL, IP))
                .doesNotThrowAnyException();
        assertThatCode(() -> guard.enforceFactorAllowed(userId, AuthMethodType.PASSWORD, EMAIL, IP))
                .doesNotThrowAnyException();
    }

    @Test
    @DisplayName("A successful factor resets only that factor's counter")
    void factorSuccessResetsOnlyItsOwnCounter() {
        guard.recordFailedAttempt(userId, AuthMethodType.FACE, EMAIL, IP);
        guard.recordFailedAttempt(userId, AuthMethodType.FACE, EMAIL, IP);
        guard.recordFailedAttempt(userId, AuthMethodType.TOTP, EMAIL, IP);

        guard.recordSuccess(userId, AuthMethodType.FACE);

        assertThat(faceAttempt().getFailedAttempts()).isZero();
        LoginFactorAttempt totp = store.get(LoginFactorAttemptId.of(userId, AuthMethodType.TOTP.name()));
        assertThat(totp).isNotNull();
        assertThat(totp.getFailedAttempts()).isEqualTo(1);
    }

    @Test
    @DisplayName("Completing the whole MFA flow clears every factor's strikes")
    void flowCompletionClearsAllFactors() {
        guard.recordFailedAttempt(userId, AuthMethodType.FACE, EMAIL, IP);

        guard.recordFlowCompleted(userId);

        verify(loginFactorAttemptRepository).deleteAllForUser(userId);
    }

    private LoginFactorAttempt faceAttempt() {
        LoginFactorAttempt attempt = store.get(LoginFactorAttemptId.of(userId, AuthMethodType.FACE.name()));
        assertThat(attempt).as("FACE strike row must exist").isNotNull();
        return attempt;
    }
}
