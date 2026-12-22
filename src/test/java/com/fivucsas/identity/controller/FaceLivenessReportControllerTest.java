package com.fivucsas.identity.controller;

import com.fivucsas.identity.application.dto.response.FaceLivenessReport;
import com.fivucsas.identity.application.port.input.GetFaceLivenessReportUseCase;
import com.fivucsas.identity.application.port.output.CachePort;
import com.fivucsas.identity.application.port.output.FaceLivenessReportPort.Counts;
import com.fivucsas.identity.application.service.liveness.FaceLivenessReadiness.Advice;
import com.fivucsas.identity.application.service.liveness.FaceLivenessReadiness.Reason;
import com.fivucsas.identity.domain.repository.TenantRepository;
import com.fivucsas.identity.exception.GlobalExceptionHandler;
import com.fivucsas.identity.infrastructure.email.EmailService;
import com.fivucsas.identity.infrastructure.otp.OtpService;
import com.fivucsas.identity.infrastructure.sms.SmsService;
import com.fivucsas.identity.repository.UserRepository;
import com.fivucsas.identity.security.JwtAuthenticationFilter;
import com.fivucsas.identity.security.RateLimitService;
import com.fivucsas.identity.security.TenantScopeResolver;
import com.fivucsas.identity.security.TrustedProxyIpResolver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;

import java.time.LocalDate;
import java.time.ZoneId;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(controllers = FaceLivenessReportController.class,
        excludeAutoConfiguration = {
            org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration.class,
            org.springframework.boot.autoconfigure.security.servlet.SecurityFilterAutoConfiguration.class
        })
@Import({GlobalExceptionHandler.class, TrustedProxyIpResolver.class})
@ActiveProfiles("test")
@AutoConfigureMockMvc(addFilters = false)
@DisplayName("Face liveness report endpoint")
class FaceLivenessReportControllerTest {

    private static final UUID TENANT = UUID.fromString("11111111-1111-1111-1111-111111111111");

    @Autowired private MockMvc mockMvc;

    @MockBean private GetFaceLivenessReportUseCase useCase;
    @MockBean private TenantScopeResolver tenantScopeResolver;

    // Security + infra beans needed to start the WebMvc slice.
    @MockBean private TenantRepository tenantRepository;
    @MockBean private UserRepository userRepository;
    @MockBean private JwtAuthenticationFilter jwtAuthenticationFilter;
    @MockBean private UserDetailsService userDetailsService;
    @MockBean private RateLimitService rateLimitService;
    @MockBean private PasswordEncoder passwordEncoder;
    @MockBean private CachePort cachePort;
    @MockBean private RedisConnectionFactory redisConnectionFactory;
    @MockBean private StringRedisTemplate stringRedisTemplate;
    @MockBean private OtpService otpService;
    @MockBean private EmailService emailService;
    @MockBean private SmsService smsService;

    private void reportFor(UUID scope) {
        when(tenantScopeResolver.currentScope()).thenReturn(scope);
        Counts counts = new Counts(12, 10, 7, 4, 1, 8, 1, 0, 1, 0, 0, 2, 0, 3, 1);
        LocalDate day = LocalDate.parse("2026-12-21");
        when(useCase.execute(any(), anyInt(), any())).thenReturn(new FaceLivenessReport(day, day,
                "Europe/Istanbul", "AUDIT", List.of(new FaceLivenessReport.Tenant(TENANT, "=Acme, \"A\"", "AUDIT",
                Advice.KEEP_MEASURING, List.of(Reason.TOO_FEW_DAYS, Reason.APPS_WITHOUT_PROOF), 1, counts,
                List.of(new FaceLivenessReport.Day(day, counts))))));
    }

    @Test
    @DisplayName("the caller's own scope decides which tenant is read; there is no tenant parameter to abuse")
    void json_usesTheCallersScope() throws Exception {
        reportFor(TENANT);

        mockMvc.perform(get("/api/v1/admin/face-liveness/report").param("tenantId", UUID.randomUUID().toString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenants[0].advice").value("KEEP_MEASURING"))
                .andExpect(jsonPath("$.tenants[0].total.usersWithoutProof").value(4))
                .andExpect(jsonPath("$.tenants[0].days[0].day").value("2026-12-21"));
        verify(useCase).execute(TENANT, 28, ZoneId.of("Europe/Istanbul"));
    }

    @Test
    void csv_hasOneTotalLineAndOneLinePerDay() throws Exception {
        reportFor(null);
        String counts = "12,10,7,4,1,8,1,0,1,0,0,2,0,3,1";
        String head = "\"'=Acme, \"\"A\"\"\"," + TENANT + ",AUDIT,KEEP_MEASURING,TOO_FEW_DAYS APPS_WITHOUT_PROOF,";

        mockMvc.perform(get("/api/v1/admin/face-liveness/report.csv").param("days", "7"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith("text/csv"))
                .andExpect(content().string(
                        "tenant,tenantId,mode,advice,reasons,day,checks,accepted,acceptedWithoutProof,"
                                + "usersWithoutProof,usersWithoutProofOnApps,checksWithoutProof,notMatched,"
                                + "livenessRefused,unavailable,usersAskedForPicture,usersNotSignedIn,"
                                + "enrollmentsWithoutProof,enrollmentsRefused,withoutOutcome,picturesWithoutProof\r\n"
                                + head + "all," + counts + "\r\n"
                                + head + "2026-12-21," + counts + "\r\n"));
    }

    @Test
    void outOfRangePeriodAndUnknownZone_areRejected() throws Exception {
        mockMvc.perform(get("/api/v1/admin/face-liveness/report").param("days", "181"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(get("/api/v1/admin/face-liveness/report").param("zone", "Mars/Base"))
                .andExpect(status().isBadRequest());
    }

    @Test
    @DisplayName("every endpoint is for administrators only")
    void everyEndpointIsGuarded() {
        assertThat(Arrays.stream(FaceLivenessReportController.class.getDeclaredMethods())
                .filter(m -> m.isAnnotationPresent(GetMapping.class)))
                .hasSize(2)
                .allSatisfy(m -> assertThat(m.getAnnotation(PreAuthorize.class).value())
                        .isEqualTo("@rbac.isTenantAdmin()"));
    }
}
