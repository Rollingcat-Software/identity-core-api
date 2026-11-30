package com.fivucsas.identity.entity;

import jakarta.persistence.Column;
import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Duration;
import java.time.Instant;

/**
 * Per-(user, auth method) strike counter and lock window.
 *
 * <p><b>SECURITY (defect K3).</b> The legacy counter lived on {@code users} and
 * was reset by ANY successful factor, so a caller who knows the password could
 * retry FACE forever: fail FACE 4 times, submit the password, counter resets,
 * fail FACE again. This row scopes strikes to the factor that failed, so a
 * password success resets only PASSWORD — never FACE — and FACE locks on its
 * own after {@code MAX_FAILED_ATTEMPTS}. All counters are cleared only when the
 * whole MFA flow completes.
 */
@Entity
@Table(name = "login_factor_attempts")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PRIVATE)
@Builder
public class LoginFactorAttempt {

    @EmbeddedId
    private LoginFactorAttemptId id;

    @Column(name = "failed_attempts", nullable = false)
    @Builder.Default
    private int failedAttempts = 0;

    @Column(name = "locked_until")
    private Instant lockedUntil;

    @Column(name = "updated_at", nullable = false)
    @Builder.Default
    private Instant updatedAt = Instant.now();

    public void incrementFailedAttempts() {
        this.failedAttempts++;
        this.updatedAt = Instant.now();
    }

    public void lock(Duration duration) {
        this.lockedUntil = Instant.now().plus(duration);
        this.updatedAt = Instant.now();
    }

    public boolean isLocked() {
        return lockedUntil != null && Instant.now().isBefore(lockedUntil);
    }

    public boolean isExpiredLock() {
        return lockedUntil != null && !Instant.now().isBefore(lockedUntil);
    }

    public void reset() {
        this.failedAttempts = 0;
        this.lockedUntil = null;
        this.updatedAt = Instant.now();
    }

    public long remainingLockSeconds() {
        return lockedUntil == null
                ? 0L
                : Math.max(0L, Duration.between(Instant.now(), lockedUntil).getSeconds());
    }
}
