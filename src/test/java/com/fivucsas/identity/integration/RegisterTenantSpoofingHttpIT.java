package com.fivucsas.identity.integration;

import com.fivucsas.identity.infrastructure.multitenancy.TenantContext;
import com.fivucsas.identity.security.RateLimitService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * K5 (issue #297) over the full HTTP stack: anonymous self-registration must not
 * choose the tenant from request-controlled {@code X-Tenant-ID},
 * {@code X-Tenant-Slug} or host headers. The tenant comes from tenant-owned data
 * (a verified email-domain mapping, then the operator-provisioned default
 * catch-all, else refusal); the trusted invitation path stays token-bound on
 * {@code POST /api/v1/guests/accept} and still lands in the invitation's tenant.
 *
 * <p>Gated on {@code RUN_INTEGRATION=true} like the other Testcontainers ITs.</p>
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.MOCK)
@AutoConfigureMockMvc
@Testcontainers
@EnabledIfEnvironmentVariable(named = "RUN_INTEGRATION", matches = "true")
@ActiveProfiles("integration")
@DisplayName("K5: anonymous registration tenant spoofing over HTTP")
class RegisterTenantSpoofingHttpIT {

    private static final String MOCK_MVC_CLIENT_IP = "127.0.0.1";

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("fivucsas_k5_register_test")
            .withUsername("test")
            .withPassword("test");

    @DynamicPropertySource
    static void configureProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("spring.datasource.driver-class-name", () -> "org.postgresql.Driver");
    }

    @Autowired private MockMvc mvc;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private RateLimitService rateLimitService;

    private UUID spoofTarget;
    private UUID defaultTenant;
    private final String run = UUID.randomUUID().toString().substring(0, 8);

    @BeforeEach
    void setUp() {
        TenantContext.clear();
        rateLimitService.resetRateLimit(MOCK_MVC_CLIENT_IP, RateLimitService.RateLimitType.REGISTRATION);
        spoofTarget = seedTenant("k5-spoof-" + run);
        defaultTenant = jdbc.queryForObject(
                "SELECT id FROM tenants WHERE slug = 'default'", UUID.class);
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        // V53 forbids hard DELETE; soft-delete this run's rows.
        jdbc.update("UPDATE users SET deleted_at = NOW() WHERE email LIKE ? AND deleted_at IS NULL",
                "%@" + run + ".example");
        jdbc.update("UPDATE tenants SET deleted_at = NOW() WHERE id = ?", spoofTarget);
    }

    @Test
    @DisplayName("spoofed X-Tenant-ID is ignored: unmatched domain lands in the default tenant")
    void spoofedTenantIdIgnored() throws Exception {
        String email = "attacker@" + run + ".example";

        mvc.perform(post("/api/v1/auth/register")
                        .header("X-Tenant-ID", spoofTarget.toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerBody(email)))
                .andExpect(status().isCreated());

        assertThat(tenantOf(email)).isEqualTo(defaultTenant);
    }

    @Test
    @DisplayName("spoofed X-Tenant-Slug and Host/X-Forwarded-Host are ignored")
    void spoofedTenantSlugAndHostIgnored() throws Exception {
        String email = "slugspoof@" + run + ".example";
        String spoofSlug = jdbc.queryForObject(
                "SELECT slug FROM tenants WHERE id = ?", String.class, spoofTarget);

        // MockMvc does NOT derive getServerName() from the Host header, so set it
        // explicitly — otherwise the host-spoof branch is never exercised.
        mvc.perform(post("/api/v1/auth/register")
                        .with(request -> {
                            request.setServerName(spoofSlug + ".api.fivucsas.com");
                            return request;
                        })
                        .header("X-Tenant-Slug", spoofSlug)
                        .header("Host", spoofSlug + ".api.fivucsas.com")
                        .header("X-Forwarded-Host", spoofSlug + ".api.fivucsas.com")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerBody(email)))
                .andExpect(status().isCreated());

        assertThat(tenantOf(email)).isEqualTo(defaultTenant);
    }

    @Test
    @DisplayName("invitation token still accepts the user into the invitation's tenant")
    void invitationTokenAcceptsIntoItsTenant() throws Exception {
        String email = "invitee@" + run + ".example";
        UUID inviter = seedUser(spoofTarget, "inviter-" + run + "@" + run + ".example");
        String token = "k5-token-" + UUID.randomUUID();
        jdbc.update("INSERT INTO guest_invitations (id, tenant_id, email, invited_by, status, "
                        + "invitation_token, expires_at, access_starts_at, access_ends_at, "
                        + "metadata, created_at, updated_at) "
                        + "VALUES (?, ?, ?, ?, 'PENDING', ?, ?, NOW(), ?, '{}', NOW(), NOW())",
                UUID.randomUUID(), spoofTarget, email, inviter, token,
                java.sql.Timestamp.from(Instant.now().plus(1, ChronoUnit.DAYS)),
                java.sql.Timestamp.from(Instant.now().plus(30, ChronoUnit.DAYS)));

        mvc.perform(post("/api/v1/guests/accept")
                        .header("X-Tenant-Slug", "some-other-tenant")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"token\":\"" + token + "\",\"firstName\":\"K5\","
                                + "\"lastName\":\"Invitee\",\"password\":\"Password123!\"}"))
                .andExpect(status().isCreated());

        assertThat(tenantOf(email)).isEqualTo(spoofTarget);
    }

    private String registerBody(String email) {
        return "{\"email\":\"" + email + "\",\"password\":\"Password123!\","
                + "\"firstName\":\"K5\",\"lastName\":\"Spoof\"}";
    }

    private UUID tenantOf(String email) {
        return jdbc.queryForObject(
                "SELECT tenant_id FROM users WHERE email = ? AND deleted_at IS NULL", UUID.class, email);
    }

    private UUID seedTenant(String slug) {
        UUID id = UUID.randomUUID();
        String unique = slug + "-" + id.toString().substring(0, 8);
        jdbc.update(
                "INSERT INTO tenants (id, name, slug, contact_email, status, max_users, "
                        + "biometric_enabled, session_timeout_minutes, refresh_token_validity_days, "
                        + "is_active, created_at, updated_at) "
                        + "VALUES (?, ?, ?, ?, 'ACTIVE', 100, true, 30, 7, true, NOW(), NOW())",
                id, "K5 " + unique, unique, unique + "@example.com");
        return id;
    }

    private UUID seedUser(UUID tenantId, String email) {
        UUID id = UUID.randomUUID();
        UUID identityId = UUID.randomUUID();
        jdbc.update("INSERT INTO identities (id, display_name, status, created_at, updated_at) "
                + "VALUES (?, 'K5 Test', 'ACTIVE', NOW(), NOW())", identityId);
        jdbc.update(
                "INSERT INTO users (id, tenant_id, identity_id, email, password_hash, first_name, last_name, "
                        + "user_type, status, is_active, created_at, updated_at) "
                        + "VALUES (?, ?, ?, ?, '$2a$10$dummyhashfortesting.................................', "
                        + "'K5', 'Inviter', 'TENANT_MEMBER', 'ACTIVE', true, NOW(), NOW())",
                id, tenantId, identityId, email);
        return id;
    }
}