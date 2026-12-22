package com.fivucsas.identity.controller;

import com.fivucsas.identity.application.dto.response.FaceLivenessReport;
import com.fivucsas.identity.application.port.input.GetFaceLivenessReportUseCase;
import com.fivucsas.identity.security.TenantScopeResolver;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import lombok.RequiredArgsConstructor;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.ZoneId;

/**
 * The numbers behind "measure, then enforce" for face sign-in without a proof of a live
 * person. A platform administrator sees every tenant (or the one selected with the
 * tenant switcher header), a tenant administrator only the own tenant.
 */
@RestController
@RequestMapping("/api/v1/admin/face-liveness")
@RequiredArgsConstructor
@Validated
@Tag(name = "Admin: face liveness", description = "Face sign-ins without a proof of a live person")
public class FaceLivenessReportController {

    private static final String CSV = "text/csv";

    private final GetFaceLivenessReportUseCase report;
    private final TenantScopeResolver tenantScopeResolver;

    @GetMapping(value = "/report", produces = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Face liveness decisions per tenant and day, with advice on enforcing")
    @PreAuthorize("@rbac.isTenantAdmin()")
    public ResponseEntity<FaceLivenessReport> json(
            @RequestParam(defaultValue = "28") @Min(1) @Max(180) int days,
            @RequestParam(defaultValue = "Europe/Istanbul") ZoneId zone) {
        return ResponseEntity.ok(report.execute(tenantScopeResolver.currentScope(), days, zone));
    }

    @GetMapping(value = "/report.csv", produces = CSV)
    @Operation(summary = "The same report as CSV: one line per tenant and day, and one 'all' line per tenant")
    @PreAuthorize("@rbac.isTenantAdmin()")
    public ResponseEntity<String> csv(
            @RequestParam(defaultValue = "28") @Min(1) @Max(180) int days,
            @RequestParam(defaultValue = "Europe/Istanbul") ZoneId zone) {
        return ResponseEntity.ok(FaceLivenessReportCsv.render(
                report.execute(tenantScopeResolver.currentScope(), days, zone)));
    }
}
