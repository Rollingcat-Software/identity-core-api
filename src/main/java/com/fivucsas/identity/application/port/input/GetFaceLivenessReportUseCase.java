package com.fivucsas.identity.application.port.input;

import com.fivucsas.identity.application.dto.response.FaceLivenessReport;

import java.time.ZoneId;
import java.util.UUID;

/** How many people sign in with their face without a proof of a live person, per tenant and day. */
public interface GetFaceLivenessReportUseCase {

    /**
     * @param tenantId one tenant, or null for every tenant (platform administrators only)
     * @param days     full days before today to read, today included
     * @param zone     the zone that decides where a day starts
     */
    FaceLivenessReport execute(UUID tenantId, int days, ZoneId zone);
}
