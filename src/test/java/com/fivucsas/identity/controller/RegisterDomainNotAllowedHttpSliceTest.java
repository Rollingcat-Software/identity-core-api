package com.fivucsas.identity.controller;

import com.fivucsas.identity.application.port.input.AuthenticateUserUseCase;
import com.fivucsas.identity.application.port.input.GetCurrentUserUseCase;
import com.fivucsas.identity.application.port.input.LogoutUserUseCase;
import com.fivucsas.identity.application.port.input.RefreshTokenUseCase;
import com.fivucsas.identity.application.port.input.RegisterUserUseCase;
import com.fivucsas.identity.application.port.output.AuditLogPort;
import com.fivucsas.identity.application.port.output.AuthFlowRepositoryPort;
import com.fivucsas.identity.application.port.output.BiometricServicePort;
import com.fivucsas.identity.application.port.output.CachePort;
import com.fivucsas.identity.application.port.output.EventPublisherPort;
import com.fivucsas.identity.application.port.output.MemberRoleAssignmentPort;
import com.fivucsas.identity.application.port.output.NfcCardRepositoryPort;
import com.fivucsas.identity.application.port.output.PasswordEncoderPort;
import com.fivucsas.identity.application.port.output.TokenGenerationPort;
import com.fivucsas.identity.application.port.output.WebAuthnCredentialRepositoryPort;
import com.fivucsas.identity.application.service.EnrollmentHealthService;
import com.fivucsas.identity.application.service.RegisterUserService;
import com.fivucsas.identity.domain.repository.TenantRepository;
import com.fivucsas.identity.domain.repository.UserRepository;
import com.fivucsas.identity.infrastructure.email.EmailService;
import com.fivucsas.identity.infrastructure.multitenancy.TenantFilterBypass;
import com.fivucsas.identity.infrastructure.otp.OtpService;
import com.fivucsas.identity.infrastructure.qrcode.QrCodeService;
import com.fivucsas.identity.infrastructure.sms.SmsService;
import com.fivucsas.identity.infrastructure.totp.TotpService;
import com.fivucsas.identity.infrastructure.webauthn.WebAuthnService;
import com.fivucsas.identity.repository.JpaTenantRepository;
import com.fivucsas.identity.repository.MfaSessionRepository;
import com.fivucsas.identity.repository.TenantEmailDomainRepository;
import com.fivucsas.identity.repository.UserEnrollmentRepository;
import com.fivucsas.identity.security.JwtAuthenticationFilter;
import com.fivucsas.identity.security.RateLimitService;
import com.fivucsas.identity.security.TotpSecretCipher;
import com.fivucsas.identity.security.TrustedProxyIpResolver;
import com.fivucsas.identity.service.RefreshTokenService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;

import java.util.Optional;
import java.util.function.Supplier;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * K5 (issue #297) F2 — the HTTP contract for the "nothing resolves" refusal,
 * asserted without Testcontainers.
 *
 * <p>An anonymous self-registration whose email domain matches no tenant-owned
 * mapping AND whose configured catch-all tenant does not exist must be refused
 * with HTTP 422 and must save no user. This slice wires the REAL
 * {@link RegisterUserService} behind the mocked input port so the assertion
 * covers both halves: the controller/exception-handler mapping and the
 * service's fail-closed refusal (the repository save is verified untouched).</p>
 */
@WebMvcTest(controllers = AuthController.class,
        excludeAutoConfiguration = {
                org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration.class,
                org.springframework.boot.autoconfigure.security.servlet.SecurityFilterAutoConfiguration.class
        })
@ActiveProfiles("test")
@AutoConfigureMockMvc(addFilters = false)
@Import(TrustedProxyIpResolver.class)
@DisplayName("K5: unmatched signup without a catch-all tenant returns 422 and saves nobody")
class RegisterDomainNotAllowedHttpSliceTest {

    @Autowired private MockMvc mockMvc;

    // Use-case ports — required by AuthController constructor.
    @MockBean private RegisterUserUseCase registerUserUseCase;
    @MockBean private AuthenticateUserUseCase authenticateUserUseCase;
    @MockBean private RefreshTokenUseCase refreshTokenUseCase;
    @MockBean private LogoutUserUseCase logoutUserUseCase;
    @MockBean private GetCurrentUserUseCase getCurrentUserUseCase;

    // Security wiring (filters excluded, beans still injected).
    @MockBean private JwtAuthenticationFilter jwtAuthenticationFilter;
    @MockBean private UserDetailsService userDetailsService;
    @MockBean private RateLimitService rateLimitService;

    // Repositories.
    @MockBean private TenantRepository tenantRepository;
    @MockBean private UserRepository userRepository;
    @MockBean private MfaSessionRepository mfaSessionRepository;
    @MockBean private UserEnrollmentRepository userEnrollmentRepository;

    // Services.
    @MockBean private OtpService otpService;
    @MockBean private EmailService emailService;
    @MockBean private SmsService smsService;
    @MockBean private PasswordEncoder passwordEncoder;
    @MockBean private CachePort cachePort;
    @MockBean private RedisConnectionFactory redisConnectionFactory;
    @MockBean private StringRedisTemplate stringRedisTemplate;
    @MockBean private EnrollmentHealthService enrollmentHealthService;
    @MockBean private NfcCardRepositoryPort nfcCardRepository;
    @MockBean private QrCodeService qrCodeService;
    @MockBean private WebAuthnCredentialRepositoryPort webAuthnCredentialRepository;
    @MockBean private AuditLogPort auditLogPort;
    @MockBean private AuthFlowRepositoryPort authFlowRepository;
    @MockBean private TotpService totpService;
    @MockBean private BiometricServicePort biometricService;
    @MockBean private com.fivucsas.identity.application.service.liveness.FaceSampleCheck faceSampleCheck;
    @MockBean private WebAuthnService webAuthnService;
    @MockBean private TokenGenerationPort tokenGenerator;
    @MockBean private RefreshTokenService refreshTokenService;
    @MockBean private TotpSecretCipher totpSecretCipher;
    @MockBean private com.fivucsas.identity.application.service.mfa.VerifyMfaStepService verifyMfaStepService;
    @MockBean private com.fivucsas.identity.application.service.LoginConfigService loginConfigService;
    @MockBean private com.fivucsas.identity.application.service.mfa.AvailableMethodsResolver availableMethodsResolver;
    @MockBean private com.fivucsas.identity.application.service.PuzzleLayerPolicy puzzleLayerPolicy;
    @MockBean private com.fivucsas.identity.application.port.output.PuzzleSessionGuardPort puzzleSessionGuard;
    @MockBean private com.fivucsas.identity.application.service.attestation.AttestationChallengeIssuer attestationChallengeIssuer;
    @MockBean private com.fivucsas.identity.application.service.authorTrial.AuthorTrialRecorder authorTrialRecorder;

    private JpaTenantRepository jpaTenantRepository;
    private TenantEmailDomainRepository tenantEmailDomainRepository;
    private RegisterUserService registerUserService;

    @BeforeEach
    void setUp() {
        when(rateLimitService.allowRegistrationAttempt(anyString())).thenReturn(true);

        jpaTenantRepository = mock(JpaTenantRepository.class);
        tenantEmailDomainRepository = mock(TenantEmailDomainRepository.class);
        TenantFilterBypass tenantFilterBypass = mock(TenantFilterBypass.class);
        when(tenantFilterBypass.runWithoutTenantFilter(any()))
                .thenAnswer(inv -> ((Supplier<?>) inv.getArgument(0)).get());

        registerUserService = new RegisterUserService(
                userRepository,
                jpaTenantRepository,
                tenantEmailDomainRepository,
                mock(PasswordEncoderPort.class),
                tokenGenerator,
                mock(com.fivucsas.identity.application.port.output.UserRegistrationPort.class),
                auditLogPort,
                mock(EventPublisherPort.class),
                otpService,
                emailService,
                mock(MemberRoleAssignmentPort.class),
                tenantFilterBypass);
        ReflectionTestUtils.setField(registerUserService, "defaultTenantSlug", "fivucsas");
    }

    @Test
    @DisplayName("no verified domain match and missing catch-all -> 422, no user saved")
    void unmatchedDomainWithoutCatchAllReturns422AndSavesNoUser() throws Exception {
        String email = "attacker@no-tenant.example";
        when(userRepository.existsByEmail(email)).thenReturn(false);
        when(tenantEmailDomainRepository.findByIdEmailDomainIgnoreCaseAndVerifiedTrue("no-tenant.example"))
                .thenReturn(Optional.empty());
        when(jpaTenantRepository.findByLegacyDomainIgnoreCase("no-tenant.example"))
                .thenReturn(Optional.empty());
        // Production has no `default` tenant; the configured catch-all is absent.
        when(jpaTenantRepository.findBySlug("fivucsas")).thenReturn(Optional.empty());
        when(registerUserUseCase.execute(any()))
                .thenAnswer(inv -> registerUserService.execute(inv.getArgument(0)));

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"Password123!\","
                                + "\"firstName\":\"Kay\",\"lastName\":\"Spoof\"}"))
                .andExpect(status().isUnprocessableEntity())
                .andExpect(jsonPath("$.errorCode").value("EMAIL_DOMAIN_NOT_ALLOWED"))
                .andExpect(jsonPath("$.emailDomain").value("no-tenant.example"));

        verify(userRepository, never()).save(any());
    }
}