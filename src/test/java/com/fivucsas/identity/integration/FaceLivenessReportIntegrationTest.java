package com.fivucsas.identity.integration;

import com.fivucsas.identity.application.port.output.AuditLogPort;
import com.fivucsas.identity.application.port.output.FaceLivenessReportPort;
import com.fivucsas.identity.application.port.output.FaceLivenessReportPort.Counts;
import com.fivucsas.identity.application.port.output.FaceLivenessReportPort.Row;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Event;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Evidence;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Flow;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Outcome;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Real rows written through the audit port, counted by the real query on the partitioned table. */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
@EnabledIfEnvironmentVariable(named = "RUN_INTEGRATION", matches = "true")
@ActiveProfiles("integration")
class FaceLivenessReportIntegrationTest {

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("fivucsas_test")
            .withUsername("test")
            .withPassword("test");

    @DynamicPropertySource
    static void configureProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("spring.datasource.driver-class-name", () -> "org.postgresql.Driver");
    }

    private static final ZoneId ISTANBUL = ZoneId.of("Europe/Istanbul");
    private static final String BROWSER = "Mozilla/5.0";
    private static final String APP = "okhttp/4";
    private static final LocalDate DAY1 = LocalDate.now(ISTANBUL).minusDays(2);
    private static final LocalDate DAY2 = DAY1.plusDays(1);

    @Autowired private AuditLogPort audit;
    @Autowired private FaceLivenessReportPort report;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private MockMvc mockMvc;

    private final UUID ayse = UUID.randomUUID();
    private final UUID ali = UUID.randomUUID();
    private final UUID stranger = UUID.randomUUID();
    private final UUID measured = UUID.randomUUID();
    private final UUID enforced = UUID.randomUUID();

    /** 01:30 local time: in UTC that is still the day before. */
    private static OffsetDateTime night(LocalDate day) {
        return day.atTime(1, 30).atZone(ISTANBUL).toInstant().atOffset(ZoneOffset.UTC);
    }

    private void signIn(UUID tenant, UUID person, LocalDate day, Event event, Evidence evidence, Outcome outcome,
                        String userAgent) {
        write(tenant, person, day, event, Flow.SIGN_IN, evidence, outcome, userAgent);
    }

    private void write(UUID tenant, UUID person, LocalDate day, Event event, Flow flow, Evidence evidence,
                       Outcome outcome, String userAgent) {
        audit.logFaceLivenessDecision(new FaceLivenessDecision(tenant, person, event, flow, "AUDIT",
                evidence, outcome, null, null, null, userAgent));
        int moved = jdbc.update("UPDATE audit_logs SET created_at = ? WHERE tenant_id = ? AND created_at > ?",
                night(day), tenant, Instant.now().minusSeconds(3600).atOffset(ZoneOffset.UTC));
        assertThat(moved).isEqualTo(1);
    }

    private List<Row> read(UUID tenant) {
        return report.count(tenant, DAY1.atStartOfDay(ISTANBUL).toInstant(),
                DAY2.plusDays(1).atStartOfDay(ISTANBUL).toInstant(), ISTANBUL);
    }

    @Test
    void measuredTenant_countsEveryPersonOncePerLine() {
        signIn(measured, ayse, DAY1, Event.FACE_EMBEDDING_UNPAIRED, Evidence.NONE, Outcome.ACCEPTED, BROWSER);
        signIn(measured, ayse, DAY1, Event.FACE_EMBEDDING_UNPAIRED, Evidence.NONE, Outcome.ACCEPTED, BROWSER);
        signIn(measured, ali, DAY1, Event.FACE_EMBEDDING_UNPAIRED, Evidence.NONE, Outcome.ACCEPTED, APP);
        signIn(measured, stranger, DAY1, Event.FACE_EMBEDDING_UNPAIRED, Evidence.NONE, Outcome.NOT_MATCHED, BROWSER);
        signIn(measured, ayse, DAY2, Event.FACE_EMBEDDING_UNPAIRED, Evidence.NONE, Outcome.ACCEPTED, BROWSER);
        signIn(measured, ali, DAY2, Event.FACE_IMAGE_CHECKED, Evidence.PHOTO_CHECK, Outcome.ACCEPTED, APP);
        signIn(measured, stranger, DAY2, Event.FACE_IMAGE_CHECKED, Evidence.NONE, Outcome.UNAVAILABLE, BROWSER);
        write(measured, stranger, DAY2, Event.FACE_EMBEDDING_ENROLL_UNPAIRED, Flow.ENROLLMENT, Evidence.NONE,
                Outcome.ACCEPTED, null);

        assertThat(read(measured)).containsExactly(
                new Row(measured, null, null, new Counts(7, 5, 4, 2, 1, 5, 1, 0, 1, 0, 0, 1, 0, 0, 0)),
                new Row(measured, null, DAY1, new Counts(4, 3, 3, 2, 1, 4, 1, 0, 0, 0, 0, 0, 0, 0, 0)),
                new Row(measured, null, DAY2, new Counts(3, 2, 1, 1, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 0)));
    }

    @Test
    void aPictureTheProcessorDidNotVouchFor_isCountedApart() {
        signIn(measured, ayse, DAY1, Event.FACE_IMAGE_CHECKED, Evidence.NONE, Outcome.ACCEPTED, BROWSER);
        signIn(measured, ayse, DAY1, Event.FACE_IMAGE_CHECKED, Evidence.PHOTO_CHECK, Outcome.ACCEPTED, BROWSER);

        assertThat(read(measured)).first().isEqualTo(
                new Row(measured, null, null, new Counts(2, 2, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1)));
    }

    @Test
    void enforcedTenant_showsWhoWasAskedAndDidNotGetIn() {
        signIn(enforced, ayse, DAY1, Event.FACE_IMAGE_REQUIRED, Evidence.NONE, Outcome.IMAGE_REQUESTED, BROWSER);
        signIn(enforced, ayse, DAY1, Event.FACE_IMAGE_CHECKED, Evidence.PHOTO_CHECK, Outcome.ACCEPTED, BROWSER);
        signIn(enforced, ali, DAY1, Event.FACE_IMAGE_REQUIRED, Evidence.NONE, Outcome.IMAGE_REQUESTED, APP);
        signIn(enforced, stranger, DAY1, Event.FACE_IMAGE_CHECKED, Evidence.NONE, Outcome.LIVENESS_REFUSED, BROWSER);
        write(enforced, stranger, DAY1, Event.FACE_IMAGE_REQUIRED, Flow.ENROLLMENT, Evidence.NONE,
                Outcome.IMAGE_REQUESTED, null);

        Counts expected = new Counts(2, 1, 0, 0, 0, 0, 0, 1, 0, 2, 1, 0, 1, 0, 0);
        assertThat(read(enforced)).containsExactly(
                new Row(enforced, null, null, expected), new Row(enforced, null, DAY1, expected));
        assertThat(read(null)).extracting(Row::tenantId).contains(enforced);
    }

    @Test
    void rowsFromBeforeOutcomesWereRecorded_areShownApart() {
        jdbc.update("INSERT INTO audit_logs (id, tenant_id, action, resource_type, resource_id, success, metadata, "
                        + "created_at) VALUES (?, ?, 'FACE_EMBEDDING_UNPAIRED', 'SECURITY', ?, true, "
                        + "'{\"details\":\"x\"}'::jsonb, ?)",
                UUID.randomUUID(), measured, ayse, night(DAY1));

        assertThat(read(measured)).first().isEqualTo(
                new Row(measured, null, null, new Counts(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0)));
    }

    @Test
    void report_WhenAnonymous_ShouldBeUnauthorized() throws Exception {
        mockMvc.perform(get("/api/v1/admin/face-liveness/report")).andExpect(status().isUnauthorized());
    }
}
