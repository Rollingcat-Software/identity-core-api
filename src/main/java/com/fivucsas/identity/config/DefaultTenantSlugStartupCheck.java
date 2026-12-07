package com.fivucsas.identity.config;

import com.fivucsas.identity.entity.Tenant;
import com.fivucsas.identity.entity.TenantStatus;
import com.fivucsas.identity.repository.JpaTenantRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * K5 (issue #297) — startup sanity check for the public-registration catch-all
 * tenant.
 *
 * <p>An uninvited self-registration whose email domain matches no tenant-owned
 * mapping lands in the tenant configured by {@code app.default-tenant-slug}
 * (production: the existing {@code fivucsas} tenant; there is NO {@code default}
 * tenant in production). If that slug does not resolve, registration stays
 * <b>fail-closed</b> (HTTP 422) rather than joining an arbitrary tenant — but an
 * operator would otherwise only discover the misconfiguration from user-facing
 * 422s. This check logs a clear WARN at startup instead of crashing, so the
 * service still boots and other flows are unaffected.</p>
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class DefaultTenantSlugStartupCheck {

    private final JpaTenantRepository tenantRepository;

    @Value("${app.default-tenant-slug:fivucsas}")
    private String defaultTenantSlug;

    @EventListener(ApplicationReadyEvent.class)
    public void verifyCatchAllTenantExists() {
        if (defaultTenantSlug == null || defaultTenantSlug.isBlank()) {
            log.warn("REGISTRATION CATCH-ALL NOT CONFIGURED: app.default-tenant-slug is blank. "
                    + "Self-registrations whose email domain matches no tenant will be refused (422). "
                    + "Set APP_DEFAULT_TENANT_SLUG to an existing ACTIVE tenant slug.");
            return;
        }

        try {
            Tenant tenant = tenantRepository.findBySlug(defaultTenantSlug).orElse(null);
            if (tenant == null) {
                log.warn("REGISTRATION CATCH-ALL MISSING: no tenant with slug '{}' exists. "
                        + "Self-registrations whose email domain matches no tenant will be refused (422). "
                        + "Provision that tenant or set APP_DEFAULT_TENANT_SLUG to an existing one.",
                        defaultTenantSlug);
            } else if (tenant.getStatus() != TenantStatus.ACTIVE) {
                log.warn("REGISTRATION CATCH-ALL NOT ACTIVE: tenant '{}' (id={}) has status {}. "
                        + "Self-registrations whose email domain matches no tenant may be refused (422).",
                        defaultTenantSlug, tenant.getId(), tenant.getStatus());
            } else {
                log.info("Registration catch-all tenant '{}' (id={}) is present and ACTIVE.",
                        defaultTenantSlug, tenant.getId());
            }
        } catch (RuntimeException ex) {
            // Never fail startup on this diagnostic — migrations/DB may still be
            // settling when ApplicationReadyEvent fires.
            log.warn("Could not verify registration catch-all tenant '{}': {}",
                    defaultTenantSlug, ex.getMessage());
        }
    }
}