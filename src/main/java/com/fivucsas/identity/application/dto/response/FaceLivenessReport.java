package com.fivucsas.identity.application.dto.response;

import com.fivucsas.identity.application.port.output.FaceLivenessReportPort.Counts;
import com.fivucsas.identity.application.service.liveness.FaceLivenessReadiness.Advice;
import com.fivucsas.identity.application.service.liveness.FaceLivenessReadiness.Reason;

import java.time.LocalDate;
import java.util.List;
import java.util.UUID;

/** Counts only: no person, no address, no picture. */
public record FaceLivenessReport(LocalDate from, LocalDate to, String zone, String globalMode,
                                 List<Tenant> tenants) {

    public record Tenant(UUID tenantId, String name, String mode, Advice advice, List<Reason> reasons,
                         long measuredDays, Counts total, List<Day> days) {
    }

    public record Day(LocalDate day, Counts counts) {
    }
}
