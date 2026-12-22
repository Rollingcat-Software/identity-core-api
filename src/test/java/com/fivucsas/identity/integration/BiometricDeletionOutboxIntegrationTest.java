package com.fivucsas.identity.integration;

import com.fivucsas.identity.application.port.output.BiometricDeletionOutboxPort;
import com.fivucsas.identity.application.port.output.BiometricDeletionOutboxPort.Method;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/** The real SQL behind the retry of a biometric deletion after a revocation. */
@SpringBootTest
@Testcontainers
@EnabledIfEnvironmentVariable(named = "RUN_INTEGRATION", matches = "true")
@ActiveProfiles("integration")
@DisplayName("Biometric deletion outbox: revocation retry against PostgreSQL")
class BiometricDeletionOutboxIntegrationTest {

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("fivucsas_outbox_test").withUsername("test").withPassword("test");

    @DynamicPropertySource
    static void configureProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("spring.datasource.driver-class-name", () -> "org.postgresql.Driver");
    }

    @Autowired private BiometricDeletionOutboxPort outbox;
    @Autowired private JdbcTemplate jdbc;

    private UUID tenantId;
    private UUID userId;

    @BeforeEach
    void seed() {
        tenantId = UUID.randomUUID();
        userId = UUID.randomUUID();
        jdbc.update("INSERT INTO tenants (id, name, slug, contact_email, status, max_users, biometric_enabled, "
                + "session_timeout_minutes, refresh_token_validity_days, is_active, created_at, updated_at) "
                + "VALUES (?, ?, ?, ?, 'ACTIVE', 100, true, 30, 7, true, NOW(), NOW())",
                tenantId, "Outbox " + tenantId, "outbox-" + tenantId, "outbox-" + tenantId + "@example.com");
        jdbc.update("INSERT INTO users (id, tenant_id, email, password_hash, first_name, last_name, status, "
                + "is_active, created_at, updated_at) VALUES (?, ?, ?, 'not-a-hash', 'Outbox', 'Test', 'ACTIVE', "
                + "true, NOW(), NOW())", userId, tenantId, "outbox-" + userId + "@example.com");
    }

    @Test
    @DisplayName("a completed order starts again when the same method is revoked a second time")
    void enqueueAgain_reopensACompletedOrder() {
        outbox.enqueueAgain(userId, Method.FACE);
        assertThat(isDue()).isTrue();
        jdbc.update("UPDATE biometric_deletion_outbox SET completed_at = now(), attempts = 7 WHERE user_id = ?", userId);
        assertThat(isDue()).isFalse();

        outbox.enqueueAgain(userId, Method.FACE);

        assertThat(isDue()).isTrue();
        assertThat(jdbc.queryForObject("SELECT attempts FROM biometric_deletion_outbox WHERE user_id = ?",
                Integer.class, userId)).isZero();
    }

    @Test
    @DisplayName("an order never deletes the template of a user who enrolled again after it")
    void findDue_respectsANewerEnrollment() {
        outbox.enqueueAgain(userId, Method.FACE);
        enrollment("VOICE", "ENROLLED", Instant.now().plusSeconds(1));
        assertThat(isDue()).as("another method does not matter").isTrue();

        enrollment("FACE", "ENROLLED", Instant.now().plusSeconds(1));
        assertThat(isDue()).isFalse();

        jdbc.update("UPDATE user_enrollments SET status = 'REVOKED' WHERE user_id = ?", userId);
        assertThat(isDue()).as("revoked again").isTrue();
    }

    @Test
    @DisplayName("an enrollment from before the order, or an abandoned one, does not hold the order back")
    void findDue_ignoresOldEnrollments() {
        outbox.enqueueAgain(userId, Method.FACE);
        jdbc.update("UPDATE biometric_deletion_outbox SET created_at = ? WHERE user_id = ?",
                java.sql.Timestamp.from(Instant.now().minus(3, ChronoUnit.HOURS)), userId);

        enrollment("FACE", "PENDING", Instant.now());
        assertThat(isDue()).as("enrolling right now").isFalse();
        jdbc.update("DELETE FROM user_enrollments WHERE user_id = ?", userId);

        enrollment("FACE", "PENDING", Instant.now().minus(2, ChronoUnit.HOURS));
        assertThat(isDue()).as("given up two hours ago").isTrue();
        jdbc.update("DELETE FROM user_enrollments WHERE user_id = ?", userId);

        enrollment("FACE", "ENROLLED", Instant.now().minus(5, ChronoUnit.HOURS));
        assertThat(isDue()).as("enrolled before the order").isTrue();
    }

    private void enrollment(String method, String status, Instant at) {
        java.sql.Timestamp when = java.sql.Timestamp.from(at);
        jdbc.update("INSERT INTO user_enrollments (user_id, tenant_id, auth_method_type, status, enrolled_at, "
                + "created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                userId, tenantId, method, status, "ENROLLED".equals(status) ? when : null, when, when);
    }

    private boolean isDue() {
        return outbox.findDue(Instant.now().plusSeconds(1), 100, 1000).stream()
                .anyMatch(order -> order.userId().equals(userId) && order.method() == Method.FACE);
    }
}
