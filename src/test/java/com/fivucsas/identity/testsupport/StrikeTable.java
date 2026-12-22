package com.fivucsas.identity.testsupport;

import com.fivucsas.identity.entity.LoginFactorAttempt;
import com.fivucsas.identity.repository.LoginFactorAttemptRepository;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;

/**
 * In-memory {@code login_factor_attempts} with the rules of the real SQL statements
 * ({@link LoginFactorAttemptRepository}), for tests that count strikes end to end.
 */
public final class StrikeTable {

    private static final class Row {
        private int strikes;
        private Instant lockedUntil;
    }

    private final Map<String, Row> rows = new HashMap<>();
    private final LoginFactorAttemptRepository repository = mock(LoginFactorAttemptRepository.class);

    public StrikeTable() {
        lenient().when(repository.reserveAttempt(any(), any(), anyInt(), any())).thenAnswer(call ->
                reserve(row(call.getArgument(0), call.getArgument(1)), call.getArgument(2), call.getArgument(3)));
        lenient().when(repository.incrementAndLock(any(), any(), anyInt(), any())).thenAnswer(call ->
                strike(row(call.getArgument(0), call.getArgument(1)), call.getArgument(2), call.getArgument(3)));
        lenient().when(repository.releaseAttempt(any(), any(), anyInt())).thenAnswer(call ->
                release(row(call.getArgument(0), call.getArgument(1)), call.getArgument(2)));
        lenient().when(repository.resetFactor(any(), any())).thenAnswer(call ->
                reset(row(call.getArgument(0), call.getArgument(1))));
        lenient().when(repository.findById(any())).thenAnswer(call -> {
            com.fivucsas.identity.entity.LoginFactorAttemptId id = call.getArgument(0);
            return Optional.of(snapshot(row(id.getUserId(), id.getAuthMethod())));
        });
    }

    public LoginFactorAttemptRepository repository() {
        return repository;
    }

    public synchronized int strikes(UUID userId, String method) {
        return row(userId, method).strikes;
    }

    public synchronized boolean isLocked(UUID userId, String method) {
        return row(userId, method).lockedUntil != null;
    }

    private synchronized Row row(UUID userId, String method) {
        return rows.computeIfAbsent(userId + "/" + method, key -> new Row());
    }

    private synchronized int reserve(Row row, int maxAttempts, Instant lockUntil) {
        return row.lockedUntil != null ? 0 : strike(row, maxAttempts, lockUntil);
    }

    private synchronized int strike(Row row, int maxAttempts, Instant lockUntil) {
        if (++row.strikes >= maxAttempts) {
            row.lockedUntil = lockUntil;
        }
        return 1;
    }

    private synchronized int release(Row row, int maxAttempts) {
        if (row.strikes == 0) {
            return 0;
        }
        if (--row.strikes < maxAttempts) {
            row.lockedUntil = null;
        }
        return 1;
    }

    private synchronized int reset(Row row) {
        row.strikes = 0;
        row.lockedUntil = null;
        return 1;
    }

    private synchronized LoginFactorAttempt snapshot(Row row) {
        LoginFactorAttempt attempt = mock(LoginFactorAttempt.class);
        lenient().when(attempt.getFailedAttempts()).thenReturn(row.strikes);
        lenient().when(attempt.getLockedUntil()).thenReturn(row.lockedUntil);
        lenient().when(attempt.remainingLockSeconds()).thenReturn(900L);
        return attempt;
    }
}
