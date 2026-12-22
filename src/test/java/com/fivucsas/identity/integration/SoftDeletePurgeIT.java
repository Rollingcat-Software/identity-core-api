package com.fivucsas.identity.integration;

import com.fivucsas.identity.application.port.output.BiometricServicePort;
import com.fivucsas.identity.application.service.BiometricDeletionOutboxWorker;
import com.fivucsas.identity.application.service.SoftDeletePurgeJob;
import com.fivucsas.identity.application.service.SoftDeletePurgeJob.PurgeResult;
import org.assertj.core.api.SoftAssertions;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Proof on the real, fully migrated PostgreSQL schema that {@link SoftDeletePurgeJob}
 * erases every account that is due, only those, and one by one.
 *
 * <p>The job deletes personal data for good, so nothing here is mocked except the
 * biometric service: foreign keys, the V53 delete guard, the audit table and the
 * deletion outbox are the real ones.</p>
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE)
@Testcontainers
@ExtendWith(OutputCaptureExtension.class)
@EnabledIfEnvironmentVariable(named = "RUN_INTEGRATION", matches = "true")
@ActiveProfiles("integration")
@TestPropertySource(properties = {
        "app.purge.softDelete.enabled=true",
        // The tests drain the outbox themselves; the background worker must not interfere.
        "app.biometric-deletion.outbox.enabled=false",
        // West of UTC, so a waiting time that mixes up time zones would erase accounts too early.
        "spring.datasource.hikari.connection-init-sql=SET TIME ZONE 'America/New_York'"
})
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
@DisplayName("Soft-delete purge on the real schema")
class SoftDeletePurgeIT {

    private static final String DUE = "NOW() - INTERVAL '45 days'";

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("fivucsas_purge_test")
            .withUsername("test")
            .withPassword("test");

    @DynamicPropertySource
    static void configureProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("spring.datasource.driver-class-name", () -> "org.postgresql.Driver");
    }

    @Autowired private SoftDeletePurgeJob purgeJob;
    @Autowired private BiometricDeletionOutboxWorker outboxWorker;
    @Autowired private JdbcTemplate jdbc;
    @MockitoBean private BiometricServicePort biometricService;

    private UUID tenant;
    private UUID living;

    @BeforeEach
    void seedTenantAndLivingAccount() {
        tenant = UUID.randomUUID();
        jdbc.update("INSERT INTO tenants (id, name, slug, contact_email, status, max_users, biometric_enabled, "
                        + "session_timeout_minutes, refresh_token_validity_days, is_active, created_at, updated_at) "
                        + "VALUES (?, ?, ?, ?, 'ACTIVE', 100, true, 30, 7, true, NOW(), NOW())",
                tenant, "Purge " + tenant, "purge-" + tenant, tenant + "@example.test");
        living = seedAccount("ACTIVE", "NULL");
    }

    @AfterEach
    void removeWhatTheTestLeft() {
        jdbc.execute("DROP TRIGGER IF EXISTS tg_test_purge ON users");
        jdbc.execute("DROP TRIGGER IF EXISTS tg_test_purge ON audit_logs");
        // Accounts a test kept on purpose must not be candidates of the next test.
        jdbc.update("UPDATE users SET deleted_at = NULL WHERE deleted_at IS NOT NULL");
    }

    // ── one transaction per account ─────────────────────────────────────

    /** Every foreign key to {@code users} that has no delete rule, with one row that uses it. */
    enum BlockingReference {
        USERS_INVITED_BY("users.invited_by") {
            void seed(SoftDeletePurgeIT t, UUID account) {
                t.jdbc.update("UPDATE users SET invited_by = ? WHERE id = ?", account, t.living);
            }
        },
        GUEST_INVITATIONS_INVITED_BY("guest_invitations.invited_by") {
            void seed(SoftDeletePurgeIT t, UUID account) {
                t.seedInvitation(account, null);
            }
        },
        GUEST_INVITATIONS_REVOKED_BY("guest_invitations.revoked_by") {
            void seed(SoftDeletePurgeIT t, UUID account) {
                t.seedInvitation(t.living, account);
            }
        },
        USER_ROLES_ASSIGNED_BY("user_roles.assigned_by") {
            void seed(SoftDeletePurgeIT t, UUID account) {
                t.jdbc.update("INSERT INTO user_roles (user_id, role_id, assigned_by) VALUES (?, ?, ?)",
                        t.living, t.seedRole(), account);
            }
        },
        ROLE_PERMISSIONS_GRANTED_BY("role_permissions.granted_by") {
            void seed(SoftDeletePurgeIT t, UUID account) {
                t.jdbc.update("INSERT INTO role_permissions (role_id, permission_id, granted_by) "
                        + "SELECT ?, id, ? FROM permissions LIMIT 1", t.seedRole(), account);
            }
        },
        SECURITY_EVENTS_RESOLVED_BY("security_events.resolved_by") {
            void seed(SoftDeletePurgeIT t, UUID account) {
                t.jdbc.update("INSERT INTO security_events (tenant_id, event_type, severity, description, resolved_by) "
                        + "VALUES (?, 'ACCOUNT_LOCKED', 'LOW', 'test', ?)", t.tenant, account);
            }
        },
        AUTH_SESSIONS_USER_ID("auth_sessions.user_id") {
            void seed(SoftDeletePurgeIT t, UUID account) {
                t.jdbc.update("INSERT INTO auth_sessions (user_id, tenant_id, auth_flow_id, operation_type, expires_at) "
                        + "VALUES (?, ?, ?, 'APP_LOGIN', NOW())", account, t.tenant, t.seedFlow());
            }
        },
        VERIFICATION_SESSIONS_USER_ID("verification_sessions.user_id") {
            void seed(SoftDeletePurgeIT t, UUID account) {
                t.seedVerificationSession(account);
            }
        },
        VERIFICATION_DOCUMENTS_USER_ID("verification_documents.user_id") {
            void seed(SoftDeletePurgeIT t, UUID account) {
                t.jdbc.update("INSERT INTO verification_documents (session_id, user_id, document_type) "
                        + "VALUES (?, ?, 'ID_CARD')", t.seedVerificationSession(t.living), account);
            }
        };

        final String column;

        BlockingReference(String column) {
            this.column = column;
        }

        abstract void seed(SoftDeletePurgeIT t, UUID account);

        String table() {
            return column.substring(0, column.indexOf('.'));
        }
    }

    @ParameterizedTest
    @EnumSource(BlockingReference.class)
    @DisplayName("an account that is still referenced stays whole and never stops the others")
    void purge_WhenOneAccountIsStillReferenced_ShouldKeepItWholeAndPurgeTheOthers(
            BlockingReference reference, CapturedOutput output) {
        UUID blocked = seedAccount("INACTIVE", "NOW() - INTERVAL '90 days'");   // the oldest is tried first
        jdbc.update("INSERT INTO user_enrollments (user_id, tenant_id, auth_method_type, status) "
                + "VALUES (?, ?, 'FACE', 'ENROLLED')", blocked, tenant);
        reference.seed(this, blocked);
        UUID first = seedAccount("INACTIVE", DUE);
        UUID second = seedAccount("INACTIVE", DUE);

        PurgeResult result = purgeJob.purge();

        assertThat(result.purgedIds()).containsExactlyInAnyOrder(first, second);
        assertThat(result.purged()).isEqualTo(2);
        assertPurged(first);
        assertPurged(second);
        assertUntouched(blocked);
        assertThat(count("SELECT count(*) FROM user_enrollments WHERE user_id = ?", blocked)).isEqualTo(1);
        assertThat(output.getOut().lines().filter(l -> l.contains("SoftDeletePurgeJob") && l.contains(blocked.toString())))
                .as("the log names the account and the table that blocks it")
                .anyMatch(l -> l.contains("violates foreign key constraint") && l.contains(reference.table()));
    }

    @Test
    @DisplayName("a success audit entry and the deletion are one: no entry can be written, no deletion")
    void purge_WhenTheAuditEntryCannotBeWritten_ShouldKeepTheAccount() {
        UUID unaudited = seedAccount("INACTIVE", DUE);
        UUID other = seedAccount("INACTIVE", DUE);
        trigger("audit_logs", "BEFORE INSERT", "IF NEW.metadata->>'details' LIKE '%" + unaudited + "%' THEN "
                + "RAISE EXCEPTION 'audit store refuses this entry'; END IF; RETURN NEW;");

        PurgeResult result = purgeJob.purge();

        assertThat(result.purgedIds()).containsExactly(other);
        assertPurged(other);
        assertUntouched(unaudited);
    }

    // ── never an account that is not due ────────────────────────────────

    @Test
    @DisplayName("active, recently deleted and restored accounts are never touched")
    void purge_WhenAnAccountIsNotDue_ShouldNeverTouchIt() {
        UUID active = seedAccount("ACTIVE", "NULL");
        UUID locked = seedAccount("LOCKED", "NULL");
        UUID justInsideTheWindow = seedAccount("INACTIVE", "NOW() - INTERVAL '30 days' + INTERVAL '10 minutes'");
        UUID deletedNow = seedAccount("INACTIVE", "NOW()");
        UUID restored = seedAccount("INACTIVE", DUE);
        restore(restored);
        UUID markedDeletedButActive = seedAccount("ACTIVE", DUE);
        UUID justOutsideTheWindow = seedAccount("INACTIVE", "NOW() - INTERVAL '30 days' - INTERVAL '10 minutes'");

        PurgeResult result = purgeJob.purge();

        assertThat(result.purgedIds()).containsExactly(justOutsideTheWindow);
        for (UUID kept : List.of(active, locked, justInsideTheWindow, deletedNow, restored,
                markedDeletedButActive, living)) {
            assertUntouched(kept);
        }
    }

    @Test
    @DisplayName("an account restored after the run has chosen its candidates is not touched")
    void purge_WhenAnAccountIsRestoredDuringTheRun_ShouldNotTouchIt() {
        UUID first = seedAccount("INACTIVE", "NOW() - INTERVAL '90 days'");
        UUID restoredMeanwhile = seedAccount("INACTIVE", DUE);
        // Deleting the first account commits the restore of the second one.
        trigger("users", "AFTER DELETE", "UPDATE users SET deleted_at = NULL, status = 'ACTIVE', is_active = true "
                + "WHERE id = '" + restoredMeanwhile + "'; RETURN NULL;");

        PurgeResult result = purgeJob.purge();

        assertThat(result.purgedIds()).containsExactly(first);
        assertUntouched(restoredMeanwhile);
    }

    @Test
    @DisplayName("an account whose restore is still uncommitted is not touched and does not hold up the run")
    void purge_WhenARestoreIsInFlight_ShouldNotTouchTheAccount() throws Exception {
        UUID beingRestored = seedAccount("INACTIVE", "NOW() - INTERVAL '90 days'");
        UUID other = seedAccount("INACTIVE", DUE);

        CompletableFuture<PurgeResult> run;
        try (Connection restore = DriverManager.getConnection(
                postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword());
             Statement statement = restore.createStatement()) {
            restore.setAutoCommit(false);
            statement.executeUpdate("UPDATE users SET deleted_at = NULL, status = 'ACTIVE', is_active = true "
                    + "WHERE id = '" + beingRestored + "'");
            run = CompletableFuture.supplyAsync(purgeJob::purge);
            long deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
            while (!run.isDone() && !someoneWaitsForALock() && System.nanoTime() < deadline) {
                TimeUnit.MILLISECONDS.sleep(50);
            }
            restore.commit();
        }

        assertThat(run.get(60, TimeUnit.SECONDS).purgedIds()).containsExactly(other);
        assertPurged(other);
        assertUntouched(beingRestored);
    }

    // ── biometric templates ─────────────────────────────────────────────

    @Test
    @DisplayName("the order to delete the templates survives an outage of the biometric service")
    void purge_WhenTheBiometricServiceIsDown_ShouldKeepTheOrderUntilItIsDelivered() {
        UUID account = seedAccount("INACTIVE", DUE);
        when(biometricService.deleteFace(any())).thenThrow(new IllegalStateException("connection refused"));
        when(biometricService.deleteVoice(any())).thenThrow(new IllegalStateException("connection refused"));

        assertThat(purgeJob.purge().purgedIds()).containsExactly(account);
        outboxWorker.drainOnce();

        assertPurged(account);
        assertThat(pendingOrders(account)).isEqualTo(2);

        reset(biometricService);
        when(biometricService.deleteFace(any())).thenReturn(Map.of("success", true));
        when(biometricService.deleteVoice(any())).thenReturn(Map.of("success", true));
        jdbc.update("UPDATE biometric_deletion_outbox SET next_attempt_at = NOW() WHERE user_id = ?", account);
        outboxWorker.drainOnce();

        assertThat(pendingOrders(account)).isZero();
        verify(biometricService).deleteFace(account);
        verify(biometricService).deleteVoice(account);
    }

    @Test
    @DisplayName("an order that gave up, or was completed before a restore, is given again by the purge")
    void purge_WhenAnEarlierOrderIsFinished_ShouldGiveItAgain() {
        UUID account = seedAccount("INACTIVE", DUE);
        jdbc.update("INSERT INTO biometric_deletion_outbox (id, user_id, tenant_id, method, attempts, last_error, "
                + "next_attempt_at) VALUES (gen_random_uuid(), ?, ?, 'FACE', 10, 'gave up', NOW())", account, tenant);
        jdbc.update("INSERT INTO biometric_deletion_outbox (id, user_id, tenant_id, method, attempts, completed_at) "
                + "VALUES (gen_random_uuid(), ?, ?, 'VOICE', 1, NOW() - INTERVAL '40 days')", account, tenant);
        when(biometricService.deleteFace(any())).thenReturn(Map.of("success", true));
        when(biometricService.deleteVoice(any())).thenReturn(Map.of("success", true));

        purgeJob.purge();
        outboxWorker.drainOnce();

        verify(biometricService).deleteFace(account);
        verify(biometricService).deleteVoice(account);
        assertThat(pendingOrders(account)).isZero();
    }

    // ── repeated and parallel runs ──────────────────────────────────────

    @Test
    @DisplayName("a repeated run and two runs at once purge and audit every account exactly once")
    void purge_WhenRunTwiceAndInParallel_ShouldPurgeEveryAccountOnce() throws Exception {
        List<UUID> due = Stream.generate(() -> seedAccount("INACTIVE", DUE)).limit(20).toList();

        CompletableFuture<PurgeResult> one = CompletableFuture.supplyAsync(purgeJob::purge);
        CompletableFuture<PurgeResult> two = CompletableFuture.supplyAsync(purgeJob::purge);
        List<UUID> purged = new ArrayList<>(one.get(60, TimeUnit.SECONDS).purgedIds());
        purged.addAll(two.get(60, TimeUnit.SECONDS).purgedIds());
        PurgeResult repeated = purgeJob.purge();

        assertThat(purged).containsExactlyInAnyOrderElementsOf(due);
        assertThat(repeated.purged()).isZero();
        due.forEach(this::assertPurged);
    }

    // ── what the schema does with the rest ──────────────────────────────

    @Test
    @DisplayName("every foreign key to users is known: a new one needs a decision here")
    void schema_WhenATableReferencesUsers_ShouldBeOneThatIsKnown() {
        Map<String, String> rules = references();

        SoftAssertions.assertSoftly(softly -> {
            softly.assertThat(withRule(rules, "NO ACTION")).as("references that keep an account from being purged")
                    .containsExactlyInAnyOrderElementsOf(
                            Arrays.stream(BlockingReference.values()).map(r -> r.column).toList());
            softly.assertThat(withRule(rules, "CASCADE")).as("rows that are deleted with the account")
                    .containsExactlyInAnyOrder(
                            "active_sessions.user_id", "api_keys.user_id", "login_factor_attempts.user_id",
                            "mfa_sessions.user_id", "nfc_cards.user_id", "password_history.user_id",
                            "refresh_tokens.user_id", "user_devices.user_id", "user_enrollments.user_id",
                            "user_roles.user_id", "user_settings.user_id", "webauthn_credentials.user_id");
            softly.assertThat(withRule(rules, "SET NULL")).as("rows that stay without the reference")
                    .containsExactlyInAnyOrder("biometric_verification_logs.user_id", "guest_invitations.user_id",
                            "liveness_attempts.user_id", "security_events.user_id");
            softly.assertThat(columnsWithoutForeignKey()).as("columns that keep the id of a purged account")
                    .containsExactlyInAnyOrder("audit_logs.user_id", "author_trial_participants.user_id",
                            "biometric_deletion_outbox.user_id", "voice_enrollments.user_id");
        });
    }

    private static List<String> withRule(Map<String, String> rules, String rule) {
        return rules.entrySet().stream().filter(e -> e.getValue().equals(rule)).map(Map.Entry::getKey).toList();
    }

    // ── helpers ─────────────────────────────────────────────────────────

    private void assertPurged(UUID account) {
        assertThat(accountExists(account)).as("account %s is gone", account).isFalse();
        assertThat(auditEntries(account)).as("success audit entries of %s", account).isEqualTo(1);
        assertThat(count("SELECT count(*) FROM biometric_deletion_outbox WHERE user_id = ?", account))
                .as("template deletion orders of %s", account).isEqualTo(2);
    }

    private void assertUntouched(UUID account) {
        assertThat(accountExists(account)).as("account %s still exists", account).isTrue();
        assertThat(auditEntries(account)).as("success audit entries of %s", account).isZero();
        assertThat(count("SELECT count(*) FROM biometric_deletion_outbox WHERE user_id = ?", account))
                .as("template deletion orders of %s", account).isZero();
    }

    private boolean accountExists(UUID account) {
        return count("SELECT count(*) FROM users WHERE id = ?", account) == 1;
    }

    private int auditEntries(UUID account) {
        return count("SELECT count(*) FROM audit_logs WHERE action = 'USER_HARD_PURGED' "
                + "AND metadata->>'details' LIKE ?", "%" + account + "%");
    }

    private int pendingOrders(UUID account) {
        return count("SELECT count(*) FROM biometric_deletion_outbox WHERE user_id = ? AND completed_at IS NULL", account);
    }

    private int count(String sql, Object... args) {
        Integer n = jdbc.queryForObject(sql, Integer.class, args);
        return n == null ? 0 : n;
    }

    private boolean someoneWaitsForALock() {
        return count("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'") > 0;
    }

    /** {@code deletedAt} is an SQL expression, so the database clock decides like in production. */
    private UUID seedAccount(String status, String deletedAt) {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO users (id, tenant_id, email, password_hash, first_name, last_name, status, is_active, "
                        + "created_at, updated_at, deleted_at) "
                        + "VALUES (?, ?, ?, 'x', 'Purge', 'Test', ?, ?, NOW(), NOW(), " + deletedAt + ")",
                id, tenant, id + "@example.test", status, "ACTIVE".equals(status));
        return id;
    }

    private void restore(UUID account) {
        jdbc.update("UPDATE users SET deleted_at = NULL, status = 'ACTIVE', is_active = true WHERE id = ?", account);
    }

    private void seedInvitation(UUID invitedBy, UUID revokedBy) {
        jdbc.update("INSERT INTO guest_invitations (tenant_id, email, invited_by, revoked_by, expires_at, "
                        + "access_starts_at, access_ends_at) VALUES (?, 'guest@example.test', ?, ?, "
                        + "NOW() + INTERVAL '1 day', NOW(), NOW() + INTERVAL '2 days')", tenant, invitedBy, revokedBy);
    }

    private UUID seedRole() {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO roles (id, tenant_id, name) VALUES (?, ?, ?)", id, tenant, "role-" + id);
        return id;
    }

    private UUID seedFlow() {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO auth_flows (id, tenant_id, name, operation_type) VALUES (?, ?, ?, 'APP_LOGIN')",
                id, tenant, "flow-" + id);
        return id;
    }

    private UUID seedVerificationSession(UUID account) {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO verification_sessions (id, user_id, tenant_id, flow_id) VALUES (?, ?, ?, ?)",
                id, account, tenant, seedFlow());
        return id;
    }

    private void trigger(String table, String when, String body) {
        jdbc.execute("CREATE OR REPLACE FUNCTION test_purge() RETURNS trigger AS $$ BEGIN " + body
                + " END $$ LANGUAGE plpgsql");
        jdbc.execute("CREATE TRIGGER tg_test_purge " + when + " ON " + table
                + " FOR EACH ROW EXECUTE FUNCTION test_purge()");
    }

    /** {@code table.column -> delete rule} of every foreign key that points at {@code users}. */
    private Map<String, String> references() {
        Map<String, String> rules = new TreeMap<>();
        jdbc.query("SELECT c.conrelid::regclass || '.' || a.attname AS ref, "
                + "CASE c.confdeltype WHEN 'a' THEN 'NO ACTION' WHEN 'r' THEN 'NO ACTION' WHEN 'c' THEN 'CASCADE' "
                + "WHEN 'n' THEN 'SET NULL' ELSE 'SET DEFAULT' END AS rule "
                + "FROM pg_constraint c JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1] "
                + "WHERE c.contype = 'f' AND c.confrelid = 'users'::regclass",
                rs -> { rules.put(rs.getString("ref"), rs.getString("rule")); });
        return rules;
    }

    /** Columns named like a user reference ({@code user_id}, {@code *_by}, ...) that no foreign key covers. */
    private List<String> columnsWithoutForeignKey() {
        return jdbc.queryForList("SELECT cl.relname || '.' || a.attname FROM pg_attribute a "
                + "JOIN pg_class cl ON cl.oid = a.attrelid AND cl.relkind IN ('r', 'p') AND NOT cl.relispartition "
                + "WHERE cl.relnamespace = 'public'::regnamespace AND a.attnum > 0 AND NOT a.attisdropped "
                + "AND a.attname ~ '(^|_)user_id$|_by$|^owner_id$' "
                + "AND cl.relname NOT IN ('flyway_schema_history', 'shedlock') "
                + "AND NOT EXISTS (SELECT 1 FROM pg_constraint c WHERE c.contype = 'f' AND c.conrelid = cl.oid "
                + "AND c.confrelid = 'users'::regclass AND a.attnum = ANY (c.conkey))", String.class);
    }
}
