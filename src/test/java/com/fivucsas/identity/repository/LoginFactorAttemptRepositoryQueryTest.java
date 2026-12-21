package com.fivucsas.identity.repository;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import java.lang.reflect.Method;
import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Pins the SQL SHAPE of the per-factor strike writes (review F1/F2, 2026-11-30).
 *
 * <p>The lost-update race the review found lives in the statement itself, not in
 * Java control flow, so no in-memory unit test can catch a regression back to
 * {@code findById → save}. These assertions fail if the increment stops being a
 * single atomic {@code INSERT … ON CONFLICT DO UPDATE}, or if a reset/clear
 * turns back into a read-modify-write.
 */
class LoginFactorAttemptRepositoryQueryTest {

    @Test
    @DisplayName("The strike increment is ONE atomic INSERT … ON CONFLICT DO UPDATE (F1/F2)")
    void incrementIsAtomicUpsert() throws Exception {
        Method method = LoginFactorAttemptRepository.class.getMethod(
                "incrementAndLock", UUID.class, String.class, int.class, Instant.class);
        Query query = method.getAnnotation(Query.class);

        assertThat(query).as("@Query must be present").isNotNull();
        assertThat(query.nativeQuery()).as("must be native SQL").isTrue();
        assertThat(method.getAnnotation(Modifying.class))
                .as("an INSERT must be @Modifying").isNotNull();

        String sql = normalize(query.value());
        assertThat(sql)
                .startsWith("INSERT INTO login_factor_attempts")
                .contains("ON CONFLICT (user_id, auth_method) DO UPDATE")
                .as("an elapsed lock restarts the count at 1 instead of re-locking at once")
                .contains("failed_attempts = CASE WHEN login_factor_attempts.locked_until <= now() THEN 1"
                        + " ELSE login_factor_attempts.failed_attempts + 1 END")
                .contains("WHEN login_factor_attempts.locked_until <= now()"
                        + " THEN CASE WHEN :maxAttempts <= 1 THEN CAST(:lockUntil AS timestamptz) ELSE NULL END")
                .as("the lock must be decided in the same statement from the incremented value")
                .contains("login_factor_attempts.failed_attempts + 1 >= :maxAttempts")
                .contains("locked_until = CASE")
                .as("no read-then-write in the increment path")
                .doesNotContain("SELECT")
                .as("exactly one statement")
                .doesNotContain(";");
    }

    @Test
    @DisplayName("A reset is a single conditional UPDATE, never a read-modify-write (F2)")
    void resetIsSingleUpdate() throws Exception {
        Method method = LoginFactorAttemptRepository.class.getMethod(
                "resetFactor", UUID.class, String.class);
        Query query = method.getAnnotation(Query.class);

        assertThat(query).isNotNull();
        assertThat(query.nativeQuery()).isTrue();
        assertThat(method.getAnnotation(Modifying.class)).isNotNull();

        String sql = normalize(query.value());
        assertThat(sql)
                .startsWith("UPDATE login_factor_attempts")
                .contains("SET failed_attempts = 0, locked_until = NULL")
                .doesNotContain("SELECT")
                .doesNotContain(";");
    }

    @Test
    @DisplayName("The expired-lock clear is conditional on the database clock")
    void expiredLockClearIsConditional() throws Exception {
        Method method = LoginFactorAttemptRepository.class.getMethod(
                "clearExpiredFactorLock", UUID.class, String.class);
        Query query = method.getAnnotation(Query.class);

        assertThat(query).isNotNull();
        assertThat(query.nativeQuery()).isTrue();
        assertThat(method.getAnnotation(Modifying.class)).isNotNull();

        String sql = normalize(query.value());
        assertThat(sql)
                .startsWith("UPDATE login_factor_attempts")
                .contains("locked_until IS NOT NULL AND locked_until <= now()")
                .doesNotContain("SELECT")
                .doesNotContain(";");
    }

    @Test
    @DisplayName("The attempt reservation is ONE atomic guarded upsert, refused while locked")
    void reserveAttemptIsAtomicGuardUpsert() throws Exception {
        Method method = LoginFactorAttemptRepository.class.getMethod(
                "reserveAttempt", UUID.class, String.class, int.class, Instant.class);
        Query query = method.getAnnotation(Query.class);

        assertThat(query).isNotNull();
        assertThat(query.nativeQuery()).isTrue();
        assertThat(method.getAnnotation(Modifying.class)).isNotNull();

        String sql = normalize(query.value());
        assertThat(sql)
                .startsWith("INSERT INTO login_factor_attempts")
                .contains("ON CONFLICT (user_id, auth_method) DO UPDATE")
                .contains("WHERE login_factor_attempts.locked_until IS NULL OR login_factor_attempts.locked_until <= now()")
                .contains("login_factor_attempts.failed_attempts + 1 >= :maxAttempts")
                .doesNotContain("SELECT")
                .doesNotContain(";");
    }

    @Test
    @DisplayName("Giving a reservation back is ONE conditional decrement that clears only its own lock")
    void releaseAttemptIsConditionalDecrement() throws Exception {
        Method method = LoginFactorAttemptRepository.class.getMethod(
                "releaseAttempt", UUID.class, String.class, int.class);
        Query query = method.getAnnotation(Query.class);

        assertThat(query).isNotNull();
        assertThat(query.nativeQuery()).isTrue();
        assertThat(method.getAnnotation(Modifying.class)).isNotNull();

        String sql = normalize(query.value());
        assertThat(sql)
                .startsWith("UPDATE login_factor_attempts")
                .contains("SET failed_attempts = failed_attempts - 1")
                .contains("failed_attempts - 1 < :maxAttempts THEN NULL")
                .contains("AND failed_attempts > 0")
                .doesNotContain("SELECT")
                .doesNotContain(";");
    }

    private static String normalize(String sql) {
        return sql.replaceAll("\\s+", " ").trim();
    }
}