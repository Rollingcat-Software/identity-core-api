package com.fivucsas.identity.controller;

import com.fivucsas.identity.application.dto.response.FaceLivenessReport;
import com.fivucsas.identity.application.port.output.FaceLivenessReportPort.Counts;

import java.lang.reflect.RecordComponent;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

/** CSV form of the report. The count columns are the fields of {@link Counts}, in their order. */
final class FaceLivenessReportCsv {

    private static final List<RecordComponent> COUNTS = Arrays.asList(Counts.class.getRecordComponents());

    private FaceLivenessReportCsv() {
    }

    static String render(FaceLivenessReport report) {
        List<String> lines = new ArrayList<>();
        lines.add("tenant,tenantId,mode,advice,reasons,day," + COUNTS.stream()
                .map(RecordComponent::getName).collect(Collectors.joining(",")));
        for (FaceLivenessReport.Tenant tenant : report.tenants()) {
            String head = String.join(",", cell(tenant.name()), String.valueOf(tenant.tenantId()), tenant.mode(),
                    tenant.advice().name(),
                    tenant.reasons().stream().map(Enum::name).collect(Collectors.joining(" ")));
            lines.add(head + ",all," + values(tenant.total()));
            tenant.days().forEach(day -> lines.add(head + "," + day.day() + "," + values(day.counts())));
        }
        return String.join("\r\n", lines) + "\r\n";
    }

    private static String values(Counts counts) {
        return COUNTS.stream().map(component -> {
            try {
                return String.valueOf(component.getAccessor().invoke(counts));
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException(e);
            }
        }).collect(Collectors.joining(","));
    }

    /** Quoted, and never read as a formula by a spreadsheet. */
    private static String cell(String text) {
        String value = text == null ? "" : text;
        if (!value.isEmpty() && "=+-@\t\r".indexOf(value.charAt(0)) >= 0) {
            value = "'" + value;
        }
        return '"' + value.replace("\"", "\"\"") + '"';
    }
}
