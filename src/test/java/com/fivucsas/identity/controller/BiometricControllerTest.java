package com.fivucsas.identity.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fivucsas.identity.application.port.input.EnrollBiometricUseCase;
import com.fivucsas.identity.application.port.input.StepUpAuthUseCase;
import com.fivucsas.identity.application.port.input.VerifyBiometricUseCase;
import com.fivucsas.identity.application.port.output.BiometricServicePort;
import com.fivucsas.identity.application.port.output.CachePort;
import com.fivucsas.identity.domain.repository.TenantRepository;
import com.fivucsas.identity.repository.UserRepository;
import com.fivucsas.identity.infrastructure.email.EmailService;
import com.fivucsas.identity.infrastructure.otp.OtpService;
import com.fivucsas.identity.infrastructure.sms.SmsService;
import com.fivucsas.identity.security.JwtAuthenticationFilter;
import com.fivucsas.identity.security.RateLimitService;
import com.fivucsas.identity.security.RbacAuthorizationService;
import com.fivucsas.identity.security.UserSecurityService;
import com.fivucsas.identity.infrastructure.multitenancy.TenantFilterBypass;
import com.fivucsas.identity.security.BiometricEnrollmentTenantResolver;
import org.junit.jupiter.api.BeforeEach;
import com.fivucsas.identity.security.TrustedProxyIpResolver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.Import;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.util.Map;
import java.util.UUID;

import java.util.Optional;
import java.util.function.Supplier;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@WebMvcTest(controllers = BiometricController.class,
        excludeAutoConfiguration = {
            org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration.class,
            org.springframework.boot.autoconfigure.security.servlet.SecurityFilterAutoConfiguration.class
        })
@ActiveProfiles("test")
@Import({TrustedProxyIpResolver.class, BiometricEnrollmentTenantResolver.class})
@AutoConfigureMockMvc(addFilters = false)
@DisplayName("Biometric Controller Tests")
class BiometricControllerTest {

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;

    @MockBean private EnrollBiometricUseCase enrollBiometricUseCase;
    @MockBean private VerifyBiometricUseCase verifyBiometricUseCase;
    @MockBean private BiometricServicePort biometricServicePort;
    @MockBean private StepUpAuthUseCase stepUpAuthUseCase;
    @MockBean private com.fivucsas.identity.application.port.input.ManageEnrollmentUseCase manageEnrollmentUseCase;
    @MockBean private RbacAuthorizationService rbacService;
    @MockBean private com.fivucsas.identity.application.service.ClientSideEmbeddingPolicy clientSideEmbeddingPolicy;
    @MockBean private com.fivucsas.identity.application.service.ClientSideVoiceEmbeddingPolicy clientSideVoiceEmbeddingPolicy;

    // Security and infrastructure beans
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
    @MockBean private TenantFilterBypass tenantFilterBypass;
    @MockBean private UserSecurityService userSecurityService;

    /** Tenant of every enrolled user unless a test says otherwise. */
    private static final String DEFAULT_SUBJECT_TENANT = "11111111-1111-1111-1111-111111111111";

    @BeforeEach
    void resolvableSubjectsInCallersTenant() {
        when(tenantFilterBypass.runWithoutTenantFilter(any()))
                .thenAnswer(inv -> ((Supplier<?>) inv.getArgument(0)).get());
        when(userRepository.findTenantIdById(any()))
                .thenReturn(Optional.of(UUID.fromString(DEFAULT_SUBJECT_TENANT)));
        when(rbacService.canAccessTenant(any(UUID.class))).thenReturn(true);
        when(rateLimitService.allowBiometricVerification(any())).thenReturn(true);
    }

    @Test
    @DisplayName("over the per-user budget the request is refused with 429 before the processor is called")
    void overTheRateLimit_ShouldReturn429() throws Exception {
        when(rateLimitService.allowBiometricVerification(any())).thenReturn(false);

        mockMvc.perform(delete("/api/v1/biometric/face/" + UUID.randomUUID()))
                .andExpect(status().isTooManyRequests());

        verify(biometricServicePort, org.mockito.Mockito.never()).deleteFace(any());
    }

    @Test
    @DisplayName("GET /api/v1/biometric/health - Success")
    void biometricHealth_WhenHealthy_ShouldReturnOk() throws Exception {
        when(biometricServicePort.checkHealth())
                .thenReturn(Map.of("status", "healthy", "version", "1.0"));

        mockMvc.perform(get("/api/v1/biometric/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("healthy"));
    }

    @Test
    @DisplayName("GET /api/v1/biometric/health - Service unavailable")
    void biometricHealth_WhenUnhealthy_ShouldReturn503() throws Exception {
        when(biometricServicePort.checkHealth()).thenThrow(new RuntimeException("Connection refused"));

        mockMvc.perform(get("/api/v1/biometric/health"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.status").value("unhealthy"));
    }

    // Fingerprint enroll/verify tests removed (P1.4): the underlying endpoints
    // were a SHA-256 hash placeholder, not a real biometric. Platform fingerprint
    // is now WebAuthn-only — see WebAuthnControllerTest / FingerprintAuthHandlerTest.

    @Test
    @DisplayName("POST /api/v1/biometric/voice/enroll/{userId} - Missing data")
    void enrollVoice_WhenMissingData_ShouldReturnBadRequest() throws Exception {
        UUID userId = UUID.randomUUID();

        mockMvc.perform(post("/api/v1/biometric/voice/enroll/" + userId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"voiceData\":\"\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.verified").value(false))
                .andExpect(jsonPath("$.message").value("voiceData is required"));
    }

    @Test
    @DisplayName("POST /api/v1/biometric/voice/verify/{userId} - Missing data")
    void verifyVoice_WhenMissingData_ShouldReturnBadRequest() throws Exception {
        UUID userId = UUID.randomUUID();

        mockMvc.perform(post("/api/v1/biometric/voice/verify/" + userId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"voiceData\":\"\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.verified").value(false))
                .andExpect(jsonPath("$.message").value("voiceData is required"));
    }

    @Test
    @DisplayName("DELETE /api/v1/biometric/face/{userId} - Success")
    void deleteFace_WhenSuccess_ShouldReturnOk() throws Exception {
        UUID userId = UUID.randomUUID();
        when(biometricServicePort.deleteFace(userId))
                .thenReturn(Map.of("success", true));

        mockMvc.perform(delete("/api/v1/biometric/face/" + userId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.verified").value(true))
                .andExpect(jsonPath("$.message").value("Face data deleted successfully"));
    }

    @Test
    @DisplayName("POST /api/v1/biometric/voice/search - Missing voiceData")
    void searchVoice_WhenMissingData_ShouldReturnBadRequest() throws Exception {
        mockMvc.perform(post("/api/v1/biometric/voice/search")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"voiceData\":\"\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("voiceData is required"));
    }

    // P1.4: enrollFingerprint success test removed alongside the endpoint.

    /**
     * USER-BUG-4 regression: face-search must scope by the authenticated user's
     * tenant_id (derived server-side), not by an unrelated request param. The bug
     * fixed here was that the controller used to forward whatever (or nothing)
     * the client sent for `tenant_id`, causing searches to be scoped to NULL and
     * silently miss real enrollments. After the fix, the tenant_id supplied to
     * the downstream BiometricServicePort.searchFace must be the principal's
     * own tenant — even if the caller tries to override it via the form param.
     */
    @Test
    @DisplayName("POST /api/v1/biometric/search - Tenant scope is derived from authenticated user (USER-BUG-4)")
    void searchFace_ShouldScopeByCurrentUserTenant() throws Exception {
        UUID tenantUuid = UUID.fromString("11111111-1111-1111-1111-111111111111");

        // Stub the security-layer helper that the controller now depends on for
        // tenant resolution. Returning the principal's tenant id directly avoids
        // touching `entity.User` from this test (mirrors the production path
        // where the JPA entity stays inside `security..` per the hexagonal
        // boundary enforced by UserDomainBoundaryTest).
        when(rbacService.getCurrentUserTenantId()).thenReturn(Optional.of(tenantUuid));
        when(biometricServicePort.searchFace(any(), eq(tenantUuid.toString()), any(), any()))
                .thenReturn(Map.of("found", true, "matches", java.util.List.of()));

        MockMultipartFile image = new MockMultipartFile(
                "file", "face.jpg", MediaType.IMAGE_JPEG_VALUE, "fake-image-bytes".getBytes());

        mockMvc.perform(multipart("/api/v1/biometric/search")
                        .file(image)
                        // Hostile attempt to override scope: client sends a different tenant.
                        // The controller MUST ignore this and use the principal's tenant.
                        .param("tenant_id", "00000000-0000-0000-0000-000000000000"))
                .andExpect(status().isOk());

        // Verify the downstream port was invoked with the principal's tenant,
        // NOT the client-supplied form value.
        verify(biometricServicePort).searchFace(any(), eq(tenantUuid.toString()), any(), any());
    }

    // --- Issue #284: enroll tenant = the enrolled user's tenant, resolved server side ---

    private static final UUID SUBJECT_TENANT = UUID.fromString("44444444-4444-4444-4444-444444444444");

    private static MockMultipartFile faceImage(String partName) {
        return new MockMultipartFile(partName, "face.jpg", MediaType.IMAGE_JPEG_VALUE, "img".getBytes());
    }

    /** The caller is the enrolled user, by the same predicate @PreAuthorize uses. */
    private void givenCallerIs(UUID userId) {
        when(rbacService.getCurrentUserId()).thenReturn(Optional.of(userId));
        when(userSecurityService.isCurrentUser(userId)).thenReturn(true);
    }

    private void givenSubjectInTenant(UUID userId, UUID tenantId) {
        when(userRepository.findTenantIdById(userId)).thenReturn(Optional.ofNullable(tenantId));
        when(userRepository.existsById(userId)).thenReturn(true);
    }

    private org.mockito.ArgumentCaptor<com.fivucsas.identity.application.dto.command.EnrollBiometricCommand>
            imageEnrollOk(UUID userId) {
        when(enrollBiometricUseCase.execute(any()))
                .thenReturn(com.fivucsas.identity.application.dto.response.BiometricResponse.builder()
                        .success(true).message("ok").userId(userId.toString()).build());
        return org.mockito.ArgumentCaptor.forClass(
                com.fivucsas.identity.application.dto.command.EnrollBiometricCommand.class);
    }

    @Test
    void enrollFace_WhenTenantIdOmitted_ShouldEnrollUnderTheEnrolledUsersTenant() throws Exception {
        UUID userId = UUID.randomUUID();
        givenSubjectInTenant(userId, SUBJECT_TENANT);
        givenCallerIs(userId);
        var cmd = imageEnrollOk(userId);

        mockMvc.perform(multipart("/api/v1/biometric/enroll/" + userId).file(faceImage("image")))
                .andExpect(status().isOk());

        verify(enrollBiometricUseCase).execute(cmd.capture());
        org.assertj.core.api.Assertions.assertThat(cmd.getValue().getTenantId())
                .isEqualTo(SUBJECT_TENANT.toString());
    }

    @Test
    void enrollFace_WhenTenantIdHintNamesAnotherTenant_ShouldEnrollUnderTheEnrolledUsersTenant() throws Exception {
        UUID userId = UUID.randomUUID();
        givenSubjectInTenant(userId, SUBJECT_TENANT);
        givenCallerIs(userId);
        var cmd = imageEnrollOk(userId);

        mockMvc.perform(multipart("/api/v1/biometric/enroll/" + userId).file(faceImage("image"))
                        .param("tenant_id", "33333333-3333-3333-3333-333333333333"))
                .andExpect(status().isOk());

        verify(enrollBiometricUseCase).execute(cmd.capture());
        org.assertj.core.api.Assertions.assertThat(cmd.getValue().getTenantId())
                .isEqualTo(SUBJECT_TENANT.toString());
    }

    @Test
    void enrollFace_WhenAdminEnrollsSameTenantUser_ShouldEnrollUnderThatUsersTenant() throws Exception {
        UUID userId = UUID.randomUUID();
        givenSubjectInTenant(userId, SUBJECT_TENANT);
        when(rbacService.getCurrentUserId()).thenReturn(Optional.of(UUID.randomUUID()));
        when(rbacService.canAccessTenant(SUBJECT_TENANT)).thenReturn(true);
        var cmd = imageEnrollOk(userId);

        mockMvc.perform(multipart("/api/v1/biometric/enroll/" + userId).file(faceImage("image")))
                .andExpect(status().isOk());

        verify(enrollBiometricUseCase).execute(cmd.capture());
        org.assertj.core.api.Assertions.assertThat(cmd.getValue().getTenantId())
                .isEqualTo(SUBJECT_TENANT.toString());
    }

    @Test
    void enrollFace_WhenCallerEnrollsUserOfAnotherTenant_ShouldReturn403AndNotEnroll() throws Exception {
        UUID userId = UUID.randomUUID();
        givenSubjectInTenant(userId, SUBJECT_TENANT);
        when(rbacService.getCurrentUserId()).thenReturn(Optional.of(UUID.randomUUID()));
        when(rbacService.canAccessTenant(SUBJECT_TENANT)).thenReturn(false);

        mockMvc.perform(multipart("/api/v1/biometric/enroll/" + userId).file(faceImage("image")))
                .andExpect(status().isForbidden());

        verify(enrollBiometricUseCase, org.mockito.Mockito.never()).execute(any());
    }

    @Test
    void enrollFaceMulti_WhenTenantIdOmitted_ShouldEnrollUnderTheEnrolledUsersTenant() throws Exception {
        UUID userId = UUID.randomUUID();
        givenSubjectInTenant(userId, SUBJECT_TENANT);
        givenCallerIs(userId);
        when(enrollBiometricUseCase.enrollFaceMulti(any(), any(), any(), any(), any(), org.mockito.ArgumentMatchers.anyBoolean()))
                .thenReturn(Map.of("success", true));

        mockMvc.perform(multipart("/api/v1/biometric/enroll/multi/" + userId)
                        .file(faceImage("files")).file(faceImage("files")))
                .andExpect(status().isOk());

        verify(enrollBiometricUseCase).enrollFaceMulti(eq(userId), any(), eq(SUBJECT_TENANT.toString()),
                any(), any(), org.mockito.ArgumentMatchers.anyBoolean());
    }

    // --- Phase 6: JSON client-side-embedding enroll endpoint ---
    // POST /api/v1/biometric/enroll-embedding/{userId} { embedding: number[512], tenant_id? }
    // (NOTE: this controller slice runs with addFilters=false, so @PreAuthorize is
    // NOT enforced here — the authorization gate is pinned separately + deterministically
    // by BiometricControllerSecurityTest. These tests cover routing/validation/flag-gating.)

    private static String embeddingJson(int length, String tenantId) {
        StringBuilder sb = new StringBuilder("{\"embedding\":[");
        for (int i = 0; i < length; i++) {
            if (i > 0) sb.append(',');
            sb.append("0.01");
        }
        sb.append(']');
        if (tenantId != null) {
            sb.append(",\"tenant_id\":\"").append(tenantId).append('\"');
        }
        sb.append('}');
        return sb.toString();
    }

    @Test
    @DisplayName("POST enroll-embedding - flag ON + valid 512-vector → routes to use case (success)")
    void enrollEmbedding_flagOn_validVector_succeeds() throws Exception {
        UUID userId = UUID.randomUUID();
        String tenantId = "11111111-1111-1111-1111-111111111111";

        when(clientSideEmbeddingPolicy.isEnabledForTenant(tenantId)).thenReturn(true);
        when(enrollBiometricUseCase.execute(any()))
                .thenReturn(com.fivucsas.identity.application.dto.response.BiometricResponse.builder()
                        .success(true)
                        .message("Embedding enrolled")
                        .userId(userId.toString())
                        .build());

        mockMvc.perform(post("/api/v1/biometric/enroll-embedding/" + userId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(embeddingJson(512, tenantId)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.verified").value(true))
                .andExpect(jsonPath("$.message").value("Embedding enrolled"));

        // The command carried the embedding (not an image) and the resolved tenant.
        org.mockito.ArgumentCaptor<com.fivucsas.identity.application.dto.command.EnrollBiometricCommand> cmd =
                org.mockito.ArgumentCaptor.forClass(
                        com.fivucsas.identity.application.dto.command.EnrollBiometricCommand.class);
        verify(enrollBiometricUseCase).execute(cmd.capture());
        org.assertj.core.api.Assertions.assertThat(cmd.getValue().getEmbedding()).hasSize(512);
        org.assertj.core.api.Assertions.assertThat(cmd.getValue().getTenantId()).isEqualTo(tenantId);
        org.assertj.core.api.Assertions.assertThat(cmd.getValue().getFaceImage()).isNull();
        org.assertj.core.api.Assertions.assertThat(cmd.getValue().getUserId()).isEqualTo(userId.toString());
    }

    @Test
    @DisplayName("POST enroll-embedding - flag ON + tenant_id omitted → tenant of the enrolled user")
    void enrollEmbedding_WhenTenantIdOmitted_ShouldUseTheEnrolledUsersTenant() throws Exception {
        UUID userId = UUID.randomUUID();
        UUID tenantUuid = UUID.fromString("22222222-2222-2222-2222-222222222222");

        givenSubjectInTenant(userId, tenantUuid);
        givenCallerIs(userId);
        when(clientSideEmbeddingPolicy.isEnabledForTenant(tenantUuid.toString())).thenReturn(true);
        when(enrollBiometricUseCase.execute(any()))
                .thenReturn(com.fivucsas.identity.application.dto.response.BiometricResponse.builder()
                        .success(true).message("ok").userId(userId.toString()).build());

        mockMvc.perform(post("/api/v1/biometric/enroll-embedding/" + userId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(embeddingJson(512, null)))
                .andExpect(status().isOk());

        org.mockito.ArgumentCaptor<com.fivucsas.identity.application.dto.command.EnrollBiometricCommand> cmd =
                org.mockito.ArgumentCaptor.forClass(
                        com.fivucsas.identity.application.dto.command.EnrollBiometricCommand.class);
        verify(enrollBiometricUseCase).execute(cmd.capture());
        org.assertj.core.api.Assertions.assertThat(cmd.getValue().getTenantId()).isEqualTo(tenantUuid.toString());
    }

    @Test
    @DisplayName("POST enroll-embedding - flag OFF → 403, use case NEVER invoked (fail-closed)")
    void enrollEmbedding_flagOff_rejected() throws Exception {
        UUID userId = UUID.randomUUID();
        String tenantId = "11111111-1111-1111-1111-111111111111";

        when(clientSideEmbeddingPolicy.isEnabledForTenant(tenantId)).thenReturn(false);

        mockMvc.perform(post("/api/v1/biometric/enroll-embedding/" + userId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(embeddingJson(512, tenantId)))
                .andExpect(status().isForbidden());

        // Fail-closed: nothing was enrolled — the embedding path is gated entirely.
        verify(enrollBiometricUseCase, org.mockito.Mockito.never()).execute(any());
    }

    @Test
    @DisplayName("POST enroll-embedding - wrong-length vector (511) → 400, use case NEVER invoked")
    void enrollEmbedding_wrongLength_badRequest() throws Exception {
        UUID userId = UUID.randomUUID();
        String tenantId = "11111111-1111-1111-1111-111111111111";

        mockMvc.perform(post("/api/v1/biometric/enroll-embedding/" + userId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(embeddingJson(511, tenantId)))
                .andExpect(status().isBadRequest());

        verify(enrollBiometricUseCase, org.mockito.Mockito.never()).execute(any());
    }

    @Test
    @DisplayName("POST enroll-embedding - empty vector → 400, use case NEVER invoked")
    void enrollEmbedding_emptyVector_badRequest() throws Exception {
        UUID userId = UUID.randomUUID();

        mockMvc.perform(post("/api/v1/biometric/enroll-embedding/" + userId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"embedding\":[]}"))
                .andExpect(status().isBadRequest());

        verify(enrollBiometricUseCase, org.mockito.Mockito.never()).execute(any());
    }

    // ── Gap Ü2: embedding-enroll liveness rule (409 FACE_IMAGE_REQUIRED) ──

    private org.mockito.ArgumentCaptor<com.fivucsas.identity.application.dto.command.EnrollBiometricCommand>
            enrollOk(UUID userId, String tenantId) {
        when(clientSideEmbeddingPolicy.isEnabledForTenant(tenantId)).thenReturn(true);
        when(enrollBiometricUseCase.execute(any()))
                .thenReturn(com.fivucsas.identity.application.dto.response.BiometricResponse.builder()
                        .success(true).message("ok").userId(userId.toString()).build());
        return org.mockito.ArgumentCaptor.forClass(
                com.fivucsas.identity.application.dto.command.EnrollBiometricCommand.class);
    }

    @Test
    @DisplayName("POST enroll-embedding - ENFORCE refusal → 409 {code: FACE_IMAGE_REQUIRED}")
    void enrollEmbedding_enforceRefusal_returns409() throws Exception {
        UUID userId = UUID.randomUUID();
        String tenantId = "11111111-1111-1111-1111-111111111111";
        when(clientSideEmbeddingPolicy.isEnabledForTenant(tenantId)).thenReturn(true);
        when(enrollBiometricUseCase.execute(any()))
                .thenThrow(new com.fivucsas.identity.domain.exception.FaceImageRequiredException());

        mockMvc.perform(post("/api/v1/biometric/enroll-embedding/" + userId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(embeddingJson(512, tenantId)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("FACE_IMAGE_REQUIRED"))
                .andExpect(jsonPath("$.errorCode").value("FACE_IMAGE_REQUIRED"));
    }

    @Test
    @DisplayName("POST enroll-embedding - AUDIT pass-through: self-service caller → onBehalfOfOtherUser=false, 200")
    void enrollEmbedding_selfService_notOnBehalf() throws Exception {
        UUID userId = UUID.randomUUID();
        String tenantId = "11111111-1111-1111-1111-111111111111";
        var cmd = enrollOk(userId, tenantId);
        givenCallerIs(userId);
        when(rbacService.hasPermission("biometric:enroll")).thenReturn(true);

        mockMvc.perform(post("/api/v1/biometric/enroll-embedding/" + userId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(embeddingJson(512, tenantId)))
                .andExpect(status().isOk());

        verify(enrollBiometricUseCase).execute(cmd.capture());
        org.assertj.core.api.Assertions.assertThat(cmd.getValue().isOnBehalfOfOtherUser()).isFalse();
    }

    @Test
    @DisplayName("POST enroll-embedding - admin with biometric:enroll who may manage the other user → onBehalfOfOtherUser=true")
    void enrollEmbedding_operatorForAnotherUser_onBehalf() throws Exception {
        UUID userId = UUID.randomUUID();
        String tenantId = "11111111-1111-1111-1111-111111111111";
        var cmd = enrollOk(userId, tenantId);
        when(rbacService.getCurrentUserId()).thenReturn(Optional.of(UUID.randomUUID()));
        when(rbacService.hasPermission("biometric:enroll")).thenReturn(true);
        when(rbacService.isTenantAdmin()).thenReturn(true);
        when(rbacService.canManageUser(userId)).thenReturn(true);

        mockMvc.perform(post("/api/v1/biometric/enroll-embedding/" + userId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(embeddingJson(512, tenantId)))
                .andExpect(status().isOk());

        verify(enrollBiometricUseCase).execute(cmd.capture());
        org.assertj.core.api.Assertions.assertThat(cmd.getValue().isOnBehalfOfOtherUser()).isTrue();
    }

    @Test
    @DisplayName("POST enroll-embedding - biometric:enroll but not an admin (seeded USER / TENANT_EDITOR role) → not on behalf")
    void enrollEmbedding_permissionHolderNotAdmin_notOnBehalf() throws Exception {
        UUID userId = UUID.randomUUID();
        String tenantId = "11111111-1111-1111-1111-111111111111";
        var cmd = enrollOk(userId, tenantId);
        when(rbacService.getCurrentUserId()).thenReturn(Optional.of(UUID.randomUUID()));
        when(rbacService.hasPermission("biometric:enroll")).thenReturn(true);
        when(rbacService.isTenantAdmin()).thenReturn(false);
        org.mockito.Mockito.lenient().when(rbacService.canManageUser(userId)).thenReturn(true);

        mockMvc.perform(post("/api/v1/biometric/enroll-embedding/" + userId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(embeddingJson(512, tenantId)))
                .andExpect(status().isOk());

        verify(enrollBiometricUseCase).execute(cmd.capture());
        org.assertj.core.api.Assertions.assertThat(cmd.getValue().isOnBehalfOfOtherUser()).isFalse();
    }

    @Test
    @DisplayName("POST enroll-embedding - admin with biometric:enroll for a same-tenant user it cannot manage → not on behalf")
    void enrollEmbedding_adminCannotManageUser_notOnBehalf() throws Exception {
        UUID userId = UUID.randomUUID();
        String tenantId = "11111111-1111-1111-1111-111111111111";
        var cmd = enrollOk(userId, tenantId);
        when(rbacService.getCurrentUserId()).thenReturn(Optional.of(UUID.randomUUID()));
        when(rbacService.hasPermission("biometric:enroll")).thenReturn(true);
        when(rbacService.isTenantAdmin()).thenReturn(true);
        when(rbacService.canManageUser(userId)).thenReturn(false);

        mockMvc.perform(post("/api/v1/biometric/enroll-embedding/" + userId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(embeddingJson(512, tenantId)))
                .andExpect(status().isOk());

        verify(enrollBiometricUseCase).execute(cmd.capture());
        org.assertj.core.api.Assertions.assertThat(cmd.getValue().isOnBehalfOfOtherUser()).isFalse();
    }

    @Test
    @DisplayName("POST enroll-embedding - another user without biometric:enroll, or unresolvable caller → not on behalf")
    void enrollEmbedding_noPermissionOrUnknownCaller_notOnBehalf() throws Exception {
        UUID userId = UUID.randomUUID();
        String tenantId = "11111111-1111-1111-1111-111111111111";
        var cmd = enrollOk(userId, tenantId);
        when(rbacService.getCurrentUserId())
                .thenReturn(Optional.of(UUID.randomUUID()))
                .thenReturn(Optional.empty());
        when(rbacService.hasPermission("biometric:enroll")).thenReturn(false);

        for (int i = 0; i < 2; i++) {
            mockMvc.perform(post("/api/v1/biometric/enroll-embedding/" + userId)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(embeddingJson(512, tenantId)))
                    .andExpect(status().isOk());
        }

        verify(enrollBiometricUseCase, org.mockito.Mockito.times(2)).execute(cmd.capture());
        org.assertj.core.api.Assertions.assertThat(cmd.getAllValues())
                .allMatch(c -> !c.isOnBehalfOfOtherUser());
    }

    @Test
    @DisplayName("POST enroll-embedding - liveness mode is decided on the principal's tenant, not the body tenant_id")
    void enrollEmbedding_livenessTenantIsPrincipalTenant_notBodyHint() throws Exception {
        UUID userId = UUID.randomUUID();
        UUID principalTenant = UUID.fromString("22222222-2222-2222-2222-222222222222");
        // Hostile/mismatched body hints: another tenant's UUID, then a non-UUID string.
        String[] bodyTenants = {"33333333-3333-3333-3333-333333333333", "not-a-uuid"};
        when(rbacService.getCurrentUserTenantId()).thenReturn(Optional.of(principalTenant));
        givenCallerIs(userId);
        var cmd = enrollOk(userId, DEFAULT_SUBJECT_TENANT);

        for (String bodyTenant : bodyTenants) {
            mockMvc.perform(post("/api/v1/biometric/enroll-embedding/" + userId)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(embeddingJson(512, bodyTenant)))
                    .andExpect(status().isOk());
        }

        verify(enrollBiometricUseCase, org.mockito.Mockito.times(2)).execute(cmd.capture());
        org.assertj.core.api.Assertions.assertThat(cmd.getAllValues())
                .extracting(c -> c.getLivenessTenantId())
                .containsOnly(principalTenant.toString());
        // Issue #284: the body hint no longer scopes the bio store; the enrolled
        // user's tenant does.
        org.assertj.core.api.Assertions.assertThat(cmd.getAllValues())
                .extracting(c -> c.getTenantId())
                .containsOnly(DEFAULT_SUBJECT_TENANT);
    }

    @Test
    void enrollEmbedding_WhenCallerEnrollsUserOfAnotherTenant_ShouldReturn403AndNotEnroll() throws Exception {
        UUID userId = UUID.randomUUID();
        givenSubjectInTenant(userId, SUBJECT_TENANT);
        when(rbacService.getCurrentUserId()).thenReturn(Optional.of(UUID.randomUUID()));
        when(rbacService.canAccessTenant(SUBJECT_TENANT)).thenReturn(false);

        mockMvc.perform(post("/api/v1/biometric/enroll-embedding/" + userId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(embeddingJson(512, SUBJECT_TENANT.toString())))
                .andExpect(status().isForbidden());

        verify(enrollBiometricUseCase, org.mockito.Mockito.never()).execute(any());
    }

    @Test
    void enrollFace_WhenRootEnrollsUnknownUser_ShouldReturn404AndNotEnroll() throws Exception {
        UUID userId = UUID.randomUUID();
        when(userRepository.findTenantIdById(userId)).thenReturn(Optional.empty());
        when(userRepository.existsById(userId)).thenReturn(false);
        when(rbacService.getCurrentUserId()).thenReturn(Optional.of(UUID.randomUUID()));
        when(rbacService.isRoot()).thenReturn(true);

        mockMvc.perform(multipart("/api/v1/biometric/enroll/" + userId).file(faceImage("image")))
                .andExpect(status().isNotFound());

        verify(enrollBiometricUseCase, org.mockito.Mockito.never()).execute(any());
    }

    @Test
    void enrollFace_WhenNonRootEnrollsUnknownUser_ShouldReturn403SoUserIdsCannotBeProbed() throws Exception {
        UUID userId = UUID.randomUUID();
        when(userRepository.findTenantIdById(userId)).thenReturn(Optional.empty());
        when(userRepository.existsById(userId)).thenReturn(false);
        when(rbacService.getCurrentUserId()).thenReturn(Optional.of(UUID.randomUUID()));
        when(rbacService.isRoot()).thenReturn(false);

        mockMvc.perform(multipart("/api/v1/biometric/enroll/" + userId).file(faceImage("image")))
                .andExpect(status().isForbidden());

        verify(enrollBiometricUseCase, org.mockito.Mockito.never()).execute(any());
    }

    @Test
    void enrollFace_WhenTenantlessUserEnrollsSelf_ShouldEnrollWithoutTenant() throws Exception {
        UUID userId = UUID.randomUUID();
        givenSubjectInTenant(userId, null);
        givenCallerIs(userId);
        var cmd = imageEnrollOk(userId);

        mockMvc.perform(multipart("/api/v1/biometric/enroll/" + userId).file(faceImage("image")))
                .andExpect(status().isOk());

        verify(enrollBiometricUseCase).execute(cmd.capture());
        org.assertj.core.api.Assertions.assertThat(cmd.getValue().getTenantId()).isNull();
    }

    @Test
    void enrollFace_WhenNonRootEnrollsTenantlessUser_ShouldReturn403() throws Exception {
        UUID userId = UUID.randomUUID();
        givenSubjectInTenant(userId, null);
        when(rbacService.getCurrentUserId()).thenReturn(Optional.of(UUID.randomUUID()));
        when(rbacService.isRoot()).thenReturn(false);

        mockMvc.perform(multipart("/api/v1/biometric/enroll/" + userId).file(faceImage("image")))
                .andExpect(status().isForbidden());

        verify(enrollBiometricUseCase, org.mockito.Mockito.never()).execute(any());
    }

    @Test
    void enrollVoiceEmbedding_WhenTenantIdHintNamesAnotherTenant_ShouldEnrollUnderTheEnrolledUsersTenant() throws Exception {
        UUID userId = UUID.randomUUID();
        givenSubjectInTenant(userId, SUBJECT_TENANT);
        givenCallerIs(userId);
        when(clientSideVoiceEmbeddingPolicy.isEnabledForTenant(SUBJECT_TENANT.toString())).thenReturn(true);
        when(manageEnrollmentUseCase.getUserEnrollments(userId)).thenReturn(java.util.List.of());
        when(biometricServicePort.enrollVoiceEmbedding(any(), any(), any(), org.mockito.ArgumentMatchers.anyBoolean()))
                .thenReturn(Map.of("success", true));
        StringBuilder body = new StringBuilder("{\"embedding\":[");
        for (int i = 0; i < 256; i++) {
            body.append(i > 0 ? "," : "").append("0.01");
        }
        body.append("],\"tenant_id\":\"33333333-3333-3333-3333-333333333333\"}");

        mockMvc.perform(post("/api/v1/biometric/voice/enroll-embedding/" + userId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body.toString()))
                .andExpect(status().isOk());

        verify(biometricServicePort).enrollVoiceEmbedding(eq(SUBJECT_TENANT.toString()), eq(userId), any(),
                org.mockito.ArgumentMatchers.anyBoolean());
    }

    /** A caller that is not the subject and may not act in the subject's tenant. */
    private void givenForeignCallerFor(UUID userId) {
        givenSubjectInTenant(userId, SUBJECT_TENANT);
        when(rbacService.getCurrentUserId()).thenReturn(Optional.of(UUID.randomUUID()));
        when(userSecurityService.isCurrentUser(userId)).thenReturn(false);
        when(rbacService.canAccessTenant(SUBJECT_TENANT)).thenReturn(false);
    }

    private static String voiceEmbeddingJson() {
        StringBuilder body = new StringBuilder("{\"embedding\":[");
        for (int i = 0; i < 256; i++) {
            body.append(i > 0 ? "," : "").append("0.01");
        }
        return body.append("]}").toString();
    }

    @Test
    void enrollFaceMulti_WhenCallerEnrollsUserOfAnotherTenant_ShouldReturn403AndNotEnroll() throws Exception {
        UUID userId = UUID.randomUUID();
        givenForeignCallerFor(userId);

        mockMvc.perform(multipart("/api/v1/biometric/enroll/multi/" + userId)
                        .file(faceImage("files")).file(faceImage("files")))
                .andExpect(status().isForbidden());

        verify(enrollBiometricUseCase, org.mockito.Mockito.never()).enrollFaceMulti(
                any(), any(), any(), any(), any(), org.mockito.ArgumentMatchers.anyBoolean());
        org.mockito.Mockito.verifyNoInteractions(biometricServicePort);
    }

    @Test
    void enrollVoiceEmbedding_WhenCallerEnrollsUserOfAnotherTenant_ShouldReturn403AndNotEnroll() throws Exception {
        UUID userId = UUID.randomUUID();
        givenForeignCallerFor(userId);
        when(clientSideVoiceEmbeddingPolicy.isEnabledForTenant(any(String.class))).thenReturn(true);

        mockMvc.perform(post("/api/v1/biometric/voice/enroll-embedding/" + userId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(voiceEmbeddingJson()))
                .andExpect(status().isForbidden());

        org.mockito.Mockito.verifyNoInteractions(biometricServicePort);
    }

    @Test
    void enrollVoice_WhenCallerEnrollsUserOfAnotherTenant_ShouldReturn403AndNotEnroll() throws Exception {
        UUID userId = UUID.randomUUID();
        givenForeignCallerFor(userId);
        when(manageEnrollmentUseCase.getUserEnrollments(userId)).thenReturn(java.util.List.of());
        when(biometricServicePort.enrollVoice(any(), any(), org.mockito.ArgumentMatchers.anyBoolean()))
                .thenReturn(Map.of("success", true));

        mockMvc.perform(post("/api/v1/biometric/voice/enroll/" + userId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"voiceData\":\"UklGRgAAAABXQVZF\"}"))
                .andExpect(status().isForbidden());

        verify(biometricServicePort, org.mockito.Mockito.never()).enrollVoice(any(), any(),
                org.mockito.ArgumentMatchers.anyBoolean());
    }

    @Test
    void enrollVoice_WhenUserEnrollsSelf_ShouldEnroll() throws Exception {
        UUID userId = UUID.randomUUID();
        givenSubjectInTenant(userId, SUBJECT_TENANT);
        givenCallerIs(userId);
        when(rbacService.canAccessTenant(SUBJECT_TENANT)).thenReturn(false);
        when(manageEnrollmentUseCase.getUserEnrollments(userId)).thenReturn(java.util.List.of());
        when(biometricServicePort.enrollVoice(any(), any(), org.mockito.ArgumentMatchers.anyBoolean()))
                .thenReturn(Map.of("success", true));

        mockMvc.perform(post("/api/v1/biometric/voice/enroll/" + userId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"voiceData\":\"UklGRgAAAABXQVZF\"}"))
                .andExpect(status().isOk());

        verify(biometricServicePort).enrollVoice(eq(userId), eq("UklGRgAAAABXQVZF"), eq(false));
    }
}
