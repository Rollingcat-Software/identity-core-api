package com.fivucsas.identity.repository;

import com.fivucsas.identity.entity.LoginFactorAttempt;
import com.fivucsas.identity.entity.LoginFactorAttemptId;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.UUID;

/**
 * Repository for the per-(user, auth method) strike counters (defect K3).
 *
 * <p><b>Concurrency (review F1/F2, 2026-11-30).</b> Every write here is a
 * SINGLE atomic SQL statement — never a JPA read-modify-write. The old
 * {@code findById → increment → save} sequence was a lost-update race: two
 * parallel failures on the same {@code (user, factor)} both read N and both
 * wrote N+1, so "the 5th failure locks the factor" was untrue for a parallel
 * attacker, and two concurrent first failures collided on the primary key
 * (a 500 instead of a counted strike). The increment below is an
 * {@code INSERT … ON CONFLICT DO UPDATE} that PostgreSQL serialises on the
 * conflicting row, so every call still counts exactly one failure; the reset
 * and the expired-lock clear are plain conditional {@code UPDATE}s, which
 * cannot resurrect a value read before a concurrent increment committed.
 */
@Repository
public interface LoginFactorAttemptRepository extends JpaRepository<LoginFactorAttempt, LoginFactorAttemptId>,
        LoginFactorAttemptRepositoryCustom {

    /**
     * Atomically increments this factor's strike counter and, in the SAME
     * statement, sets the lock window when the new count reaches
     * {@code maxAttempts}. One statement ⇒ no lost update (F1) and no
     * duplicate-key failure on a concurrent first attempt (F2).
     *
     * <p>A lock that has already elapsed restarts the count at 1 in the same
     * statement, so the next failure after an expired lock never re-locks at
     * once, even when the separate expired-lock clear did not run (it is a
     * deferred effect on the login path and only logged when it fails).
     *
     * <p>The row is locked by this statement until the surrounding
     * {@code REQUIRES_NEW} transaction commit, so the count read back by the
     * caller is the serialised value and the lock decision is made from it.
     */
    @Modifying
    @Query(value = """
            INSERT INTO login_factor_attempts
                (user_id, auth_method, failed_attempts, locked_until, updated_at)
            VALUES
                (:userId, :authMethod, 1,
                 CASE WHEN :maxAttempts <= 1 THEN CAST(:lockUntil AS timestamptz) ELSE NULL END,
                 now())
            ON CONFLICT (user_id, auth_method) DO UPDATE SET
                failed_attempts = CASE
                    WHEN login_factor_attempts.locked_until <= now() THEN 1
                    ELSE login_factor_attempts.failed_attempts + 1
                END,
                locked_until = CASE
                    WHEN login_factor_attempts.locked_until <= now()
                        THEN CASE WHEN :maxAttempts <= 1 THEN CAST(:lockUntil AS timestamptz) ELSE NULL END
                    WHEN login_factor_attempts.failed_attempts + 1 >= :maxAttempts
                        THEN CAST(:lockUntil AS timestamptz)
                    ELSE login_factor_attempts.locked_until
                END,
                updated_at = now()
            """, nativeQuery = true)
    int incrementAndLock(@Param("userId") UUID userId,
                         @Param("authMethod") String authMethod,
                         @Param("maxAttempts") int maxAttempts,
                         @Param("lockUntil") Instant lockUntil);

    /**
     * Atomically reserves ONE verification attempt on this factor before the
     * factor is checked (identity-core-api review). The reservation is counted
     * as a strike at once, so a crash or timeout can never hand out a free
     * guess, and it sets the lock window when the count reaches
     * {@code maxAttempts}. Returns 1 when the attempt was reserved, 0 when the
     * factor is already locked (the {@code WHERE} rejects the whole upsert).
     * A lock that has already elapsed restarts the count at 1. Single statement:
     * no lost update across parallel sessions and no duplicate-key failure.
     */
    @Modifying
    @Query(value = """
            INSERT INTO login_factor_attempts
                (user_id, auth_method, failed_attempts, locked_until, updated_at)
            VALUES
                (:userId, :authMethod, 1,
                 CASE WHEN :maxAttempts <= 1 THEN CAST(:lockUntil AS timestamptz) ELSE NULL END,
                 now())
            ON CONFLICT (user_id, auth_method) DO UPDATE SET
                failed_attempts = CASE
                    WHEN login_factor_attempts.locked_until <= now() THEN 1
                    ELSE login_factor_attempts.failed_attempts + 1
                END,
                locked_until = CASE
                    WHEN login_factor_attempts.locked_until <= now()
                        THEN CASE WHEN :maxAttempts <= 1 THEN CAST(:lockUntil AS timestamptz) ELSE NULL END
                    WHEN login_factor_attempts.failed_attempts + 1 >= :maxAttempts
                        THEN CAST(:lockUntil AS timestamptz)
                    ELSE login_factor_attempts.locked_until
                END,
                updated_at = now()
            WHERE login_factor_attempts.locked_until IS NULL
               OR login_factor_attempts.locked_until <= now()
            """, nativeQuery = true)
    int reserveAttempt(@Param("userId") UUID userId,
                       @Param("authMethod") String authMethod,
                       @Param("maxAttempts") int maxAttempts,
                       @Param("lockUntil") Instant lockUntil);

    /**
     * Gives a reserved attempt back in a single conditional UPDATE (a proven
     * success or a technical failure where no guess was judged). Only one
     * reservation is returned, never a strike recorded by another request, and
     * a lock armed by this very reservation is cleared when the count drops
     * below {@code maxAttempts}.
     */
    @Modifying
    @Query(value = """
            UPDATE login_factor_attempts
               SET failed_attempts = failed_attempts - 1,
                   locked_until = CASE
                       WHEN locked_until IS NOT NULL AND failed_attempts - 1 < :maxAttempts THEN NULL
                       ELSE locked_until
                   END,
                   updated_at = now()
             WHERE user_id = :userId AND auth_method = :authMethod
               AND failed_attempts > 0
            """, nativeQuery = true)
    int releaseAttempt(@Param("userId") UUID userId,
                       @Param("authMethod") String authMethod,
                       @Param("maxAttempts") int maxAttempts);

    /**
     * Clears ONE factor's strikes/lock in a single statement. Safe against a
     * concurrent {@link #incrementAndLock}: PostgreSQL re-evaluates the plain
     * {@code UPDATE} against the currently committed row, so it can never
     * write back a stale {@code failed_attempts} value.
     */
    @Modifying
    @Query(value = """
            UPDATE login_factor_attempts
               SET failed_attempts = 0, locked_until = NULL, updated_at = now()
             WHERE user_id = :userId AND auth_method = :authMethod
            """, nativeQuery = true)
    int resetFactor(@Param("userId") UUID userId, @Param("authMethod") String authMethod);

    /**
     * Clears a lock that has ALREADY elapsed. Conditional on the database
     * clock so a lock concurrently re-armed by another failure (or by a
     * manual action) is never dropped by a request that read the old state.
     */
    @Modifying
    @Query(value = """
            UPDATE login_factor_attempts
               SET failed_attempts = 0, locked_until = NULL, updated_at = now()
             WHERE user_id = :userId AND auth_method = :authMethod
               AND locked_until IS NOT NULL AND locked_until <= now()
            """, nativeQuery = true)
    int clearExpiredFactorLock(@Param("userId") UUID userId, @Param("authMethod") String authMethod);

    /** Clears every factor's strikes for a user — only on a fully completed MFA flow. */
    @Modifying
    @Query("DELETE FROM LoginFactorAttempt a WHERE a.id.userId = :userId")
    int deleteAllForUser(@Param("userId") UUID userId);
}