package com.fivucsas.identity.application.service.liveness;

import com.fivucsas.identity.application.dto.response.FaceLivenessReport;
import com.fivucsas.identity.application.port.output.FaceLivenessReportPort;
import com.fivucsas.identity.application.port.output.FaceLivenessReportPort.Counts;
import com.fivucsas.identity.application.port.output.FaceLivenessReportPort.Row;
import com.fivucsas.identity.application.service.FaceEmbeddingLivenessPolicy;
import com.fivucsas.identity.application.service.authorTrial.AuthorTrialProperties;
import com.fivucsas.identity.application.service.liveness.FaceLivenessReadiness.Advice;
import com.fivucsas.identity.application.service.liveness.FaceLivenessReadiness.Reason;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("Face liveness report: periods, modes and advice per tenant")
class FaceLivenessReportServiceTest {

    private static final UUID MEASURED = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final UUID ENFORCED = UUID.fromString("22222222-2222-2222-2222-222222222222");
    private static final UUID TRIAL = UUID.fromString("33333333-3333-3333-3333-333333333333");
    private static final ZoneId ISTANBUL = ZoneId.of("Europe/Istanbul");
    /** 01:30 on 21 December in Istanbul, still the 20th in UTC. */
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-20T22:30:00Z"), ZoneOffset.UTC);

    private UUID askedTenant;
    private Instant askedFrom;
    private Instant askedTo;

    private FaceLivenessReportService service(List<Row> rows) {
        FaceLivenessReportPort port = (tenant, from, to, zone) -> {
            askedTenant = tenant;
            askedFrom = from;
            askedTo = to;
            return rows;
        };
        AuthorTrialProperties trial = new AuthorTrialProperties();
        trial.setTenantIds(List.of(TRIAL.toString()));
        return new FaceLivenessReportService(port,
                new FaceEmbeddingLivenessPolicy("AUDIT", ENFORCED.toString()), trial, CLOCK);
    }

    private static Counts accepted(long checks, long asked, long notSignedIn) {
        return new Counts(checks, checks, checks, 1, 0, checks, 0, 0, 0, asked, notSignedIn, 0, 0, 0, 0);
    }

    @Test
    void daysStartAtLocalMidnight_andTodayIsIncluded() {
        FaceLivenessReport report = service(List.of()).execute(null, 14, ISTANBUL);

        assertThat(report.from()).isEqualTo(LocalDate.parse("2026-12-08"));
        assertThat(report.to()).isEqualTo(LocalDate.parse("2026-12-21"));
        assertThat(askedTenant).isNull();
        assertThat(askedFrom).isEqualTo(Instant.parse("2026-12-07T21:00:00Z"));
        assertThat(askedTo).isEqualTo(Instant.parse("2026-12-21T21:00:00Z"));
    }

    @Test
    void eachTenantGetsItsOwnModeAndAdvice() {
        LocalDate first = LocalDate.parse("2026-12-08");
        FaceLivenessReport report = service(List.of(
                new Row(MEASURED, "Measured", null, accepted(40, 0, 0)),
                new Row(MEASURED, "Measured", first, accepted(40, 0, 0)),
                new Row(TRIAL, "Trial", null, accepted(40, 0, 0)),
                new Row(TRIAL, "Trial", first, accepted(40, 0, 0)))).execute(null, 28, ISTANBUL);

        FaceLivenessReport.Tenant measured = report.tenants().get(0);
        assertThat(measured.mode()).isEqualTo("AUDIT");
        assertThat(measured.measuredDays()).isEqualTo(14);
        assertThat(measured.advice()).isEqualTo(Advice.READY_TO_ENFORCE);
        assertThat(measured.days()).hasSize(1);
        assertThat(report.tenants().get(1).reasons()).containsExactly(Reason.AUTHOR_TRIAL_TENANT);
        // enforced, but nothing recorded: it still shows up
        FaceLivenessReport.Tenant enforced = report.tenants().get(2);
        assertThat(enforced.tenantId()).isEqualTo(ENFORCED);
        assertThat(enforced.mode()).isEqualTo("ENFORCE");
        assertThat(enforced.total()).isEqualTo(Counts.NONE);
    }

    @Test
    void peopleNotSignedIn_areCountedPerDay() {
        // One person failed on one day and got in on the next: the whole-period row says 0,
        // the days say 1 of 10.
        FaceLivenessReport report = service(List.of(
                new Row(ENFORCED, "E", null, accepted(9, 9, 0)),
                new Row(ENFORCED, "E", LocalDate.parse("2026-12-20"), accepted(4, 5, 1)),
                new Row(ENFORCED, "E", LocalDate.parse("2026-12-21"), accepted(5, 5, 0))))
                .execute(ENFORCED, 7, ISTANBUL);

        assertThat(report.tenants()).singleElement().satisfies(tenant -> {
            assertThat(tenant.advice()).isEqualTo(Advice.GO_BACK_TO_AUDIT);
            assertThat(tenant.reasons()).containsExactly(Reason.PEOPLE_NOT_SIGNED_IN);
        });
    }

    @Test
    void oneTenant_neverShowsAnother() {
        FaceLivenessReport report = service(List.of()).execute(MEASURED, 7, ISTANBUL);

        assertThat(askedTenant).isEqualTo(MEASURED);
        assertThat(report.tenants()).extracting(FaceLivenessReport.Tenant::tenantId).containsExactly(MEASURED);
    }
}
