package com.fivucsas.identity.application.service.liveness;

import com.fivucsas.identity.application.dto.response.FaceLivenessReport;
import com.fivucsas.identity.application.dto.response.FaceLivenessReport.Day;
import com.fivucsas.identity.application.dto.response.FaceLivenessReport.Tenant;
import com.fivucsas.identity.application.port.input.GetFaceLivenessReportUseCase;
import com.fivucsas.identity.application.port.output.FaceLivenessReportPort;
import com.fivucsas.identity.application.port.output.FaceLivenessReportPort.Counts;
import com.fivucsas.identity.application.port.output.FaceLivenessReportPort.Row;
import com.fivucsas.identity.application.service.FaceEmbeddingLivenessPolicy;
import com.fivucsas.identity.application.service.FaceEmbeddingLivenessPolicy.Mode;
import com.fivucsas.identity.application.service.authorTrial.AuthorTrialProperties;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Turns the counted decisions into the per-tenant report with the advice of {@link FaceLivenessReadiness}. */
@Service
public class FaceLivenessReportService implements GetFaceLivenessReportUseCase {

    private final FaceLivenessReportPort counts;
    private final FaceEmbeddingLivenessPolicy policy;
    private final AuthorTrialProperties authorTrial;
    private final Clock clock;

    @Autowired
    public FaceLivenessReportService(FaceLivenessReportPort counts, FaceEmbeddingLivenessPolicy policy,
                                     AuthorTrialProperties authorTrial) {
        this(counts, policy, authorTrial, Clock.systemUTC());
    }

    FaceLivenessReportService(FaceLivenessReportPort counts, FaceEmbeddingLivenessPolicy policy,
                              AuthorTrialProperties authorTrial, Clock clock) {
        this.counts = counts;
        this.policy = policy;
        this.authorTrial = authorTrial;
        this.clock = clock;
    }

    @Override
    public FaceLivenessReport execute(UUID tenantId, int days, ZoneId zone) {
        LocalDate today = LocalDate.now(clock.withZone(zone));
        LocalDate from = today.minusDays(days - 1L);
        List<Row> rows = counts.count(tenantId, from.atStartOfDay(zone).toInstant(),
                today.plusDays(1).atStartOfDay(zone).toInstant(), zone);

        Map<UUID, List<Row>> byTenant = new LinkedHashMap<>();
        rows.forEach(row -> byTenant.computeIfAbsent(row.tenantId(), id -> new ArrayList<>()).add(row));
        // An enforced or an asked-for tenant without a single row is a finding too.
        if (tenantId != null) {
            byTenant.computeIfAbsent(tenantId, id -> List.of());
        } else {
            policy.enforceTenantIds().forEach(id -> byTenant.computeIfAbsent(id, x -> List.of()));
        }

        List<Tenant> tenants = byTenant.entrySet().stream()
                .map(entry -> tenant(entry.getKey(), entry.getValue(), today))
                .toList();
        return new FaceLivenessReport(from, today, zone.getId(), policy.globalMode().name(), tenants);
    }

    private Tenant tenant(UUID id, List<Row> rows, LocalDate today) {
        Counts total = rows.stream().filter(row -> row.day() == null).map(Row::counts)
                .findFirst().orElse(Counts.NONE);
        List<Day> days = rows.stream().filter(row -> row.day() != null)
                .map(row -> new Day(row.day(), row.counts()))
                .toList();
        long measuredDays = days.stream().filter(day -> day.counts().checks() > 0).map(Day::day)
                .min(LocalDate::compareTo)
                .map(first -> ChronoUnit.DAYS.between(first, today) + 1)
                .orElse(0L);
        Mode mode = policy.modeFor(id);
        FaceLivenessReadiness.Assessment assessment = FaceLivenessReadiness.assess(
                mode, authorTrial.allowedTenantIds().contains(id), total, measuredDays,
                days.stream().mapToLong(day -> day.counts().usersAskedForPicture()).sum(),
                days.stream().mapToLong(day -> day.counts().usersNotSignedIn()).sum());
        return new Tenant(id, rows.stream().map(Row::tenantName).filter(java.util.Objects::nonNull)
                .findFirst().orElse(null),
                mode.name(), assessment.advice(), assessment.reasons(), measuredDays, total, days);
    }
}
