package com.fivucsas.identity.application.service.mfa;

import com.fivucsas.identity.application.port.output.AuditLogPort;
import com.fivucsas.identity.application.port.output.AuthFlowRepositoryPort;
import com.fivucsas.identity.application.port.output.TokenGenerationPort;
import com.fivucsas.identity.application.service.EnrollmentHealthService;
import com.fivucsas.identity.domain.exception.OtpAttemptsExhaustedException;
import com.fivucsas.identity.domain.model.auth.AuthMethodCategory;
import com.fivucsas.identity.domain.model.auth.AuthMethodType;
import com.fivucsas.identity.domain.model.auth.OperationType;
import com.fivucsas.identity.domain.model.auth.StepType;
import com.fivucsas.identity.domain.repository.UserRepository;
import com.fivucsas.identity.entity.AuthFlow;
import com.fivucsas.identity.entity.AuthFlowStep;
import com.fivucsas.identity.entity.AuthMethod;
import com.fivucsas.identity.entity.MfaSession;
import com.fivucsas.identity.entity.RefreshToken;
import com.fivucsas.identity.entity.User;
import com.fivucsas.identity.entity.UserStatus;
import com.fivucsas.identity.repository.MfaSessionRepository;
import com.fivucsas.identity.service.RefreshTokenService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Service-level tests for {@link VerifyMfaStepService}, the orchestrator
 * extracted from {@code AuthController.verifyMfaStep} during the P2.9
 * refactor.
 *
 * <p>Coverage:
 * <ul>
 *   <li>Per-method handler dispatch — 4 representative methods (PASSWORD,
 *       TOTP, FACE, HARDWARE_KEY) verify the orchestrator routes to the
 *       correct handler and surfaces its result.</li>
 *   <li>Final-step completion mints access + refresh tokens and emits the
 *       MFA_COMPLETE audit event with the accumulated RFC 8176 {@code amr}
 *       claim.</li>
 *   <li>Mid-flow step advancement emits MFA_STEP_COMPLETED audit and saves
 *       the session without minting tokens.</li>
 *   <li>Failure path emits MFA_STEP_FAILED audit (ported from legacy
 *       AuthControllerTest).</li>
 *   <li>Substitution-guard logic (METHOD_ALREADY_USED) — ports the three
 *       legacy AuthControllerTest cases that were disabled when the
 *       business logic moved here:
 *       (1) retrying the same method on the same step is allowed;
 *       (2) submitting a previously-completed method at a step whose
 *           configured method differs is rejected;
 *       (3) submitting a previously-completed method at a step whose
 *           configured method matches is allowed (legitimate repeat).</li>
 * </ul>
 */
@ExtendWith(MockitoExtension.class)
class VerifyMfaStepServiceTest {

    @Mock private MfaSessionRepository mfaSessionRepository;
    @Mock private UserRepository userRepository;
    @Mock private AuthFlowRepositoryPort authFlowRepository;
    @Mock private EnrollmentHealthService enrollmentHealthService;
    @Mock private TokenGenerationPort tokenGenerator;
    @Mock private RefreshTokenService refreshTokenService;
    @Mock private AuditLogPort auditLogPort;

    @Mock private VerifyMfaStepHandler passwordHandler;
    @Mock private VerifyMfaStepHandler totpHandler;
    @Mock private VerifyMfaStepHandler faceHandler;
    @Mock private VerifyMfaStepHandler hardwareKeyHandler;
    @Mock private VerifyMfaStepHandler emailOtpHandler;
    @Mock private com.fivucsas.identity.application.service.TenantAuthMethodPolicy tenantAuthMethodPolicy;
    @Mock private com.fivucsas.identity.application.service.LoginAccountStateGuard loginAccountStateGuard;
    @Mock private com.fivucsas.identity.application.port.input.ManageDeviceUseCase manageDeviceUseCase;

    // Real runner over a resource-less manager: the step's transaction boundaries are
    // real, so a test can see whether a transaction is open when a call runs (#285).
    private final com.fivucsas.identity.application.service.transaction.TrackingTransactionManager transactionManager =
            new com.fivucsas.identity.application.service.transaction.TrackingTransactionManager();
    private final com.fivucsas.identity.application.service.transaction.TransactionRunner transactionRunner =
            new com.fivucsas.identity.application.service.transaction.TransactionRunner(transactionManager);

    private VerifyMfaStepService service;

    private static final String SESSION_TOKEN = "test-session-token";
    private static final String CLIENT_IP = "10.0.0.1";
    private static final String UA = "test-agent/1.0";

    @BeforeEach
    void setUp() {
        // Stub the supports() of every handler so the service's constructor
        // (which builds an EnumMap) can register them. lenient() because not
        // every test uses every handler.
        lenient().when(passwordHandler.supports()).thenReturn(AuthMethodType.PASSWORD);
        lenient().when(totpHandler.supports()).thenReturn(AuthMethodType.TOTP);
        lenient().when(faceHandler.supports()).thenReturn(AuthMethodType.FACE);
        lenient().when(hardwareKeyHandler.supports()).thenReturn(AuthMethodType.HARDWARE_KEY);
        lenient().when(emailOtpHandler.supports()).thenReturn(AuthMethodType.EMAIL_OTP);

        // Default: no method explicitly disabled (fail-open) — every existing
        // test exercises the happy path. The dedicated enforcement test below
        // overrides this for the method under test.
        lenient().when(tenantAuthMethodPolicy.isLoginMethodAllowedForTenant(any(), any()))
                .thenReturn(true);

        service = new VerifyMfaStepService(
                List.of(passwordHandler, totpHandler, faceHandler, hardwareKeyHandler, emailOtpHandler),
                mfaSessionRepository, userRepository, authFlowRepository,
                enrollmentHealthService, tokenGenerator, refreshTokenService, auditLogPort,
                new AvailableMethodsResolver(), tenantAuthMethodPolicy, loginAccountStateGuard,
                manageDeviceUseCase, transactionRunner);
    }

    // ============== Handler dispatch — 4 representative methods ==============

    @Test
    void dispatchesToPasswordHandler() {
        UUID userId = UUID.randomUUID();
        UUID flowId = UUID.randomUUID();
        MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 1, 2, "[]");
        AuthFlow flow = flowOf(flowId,
                stepOf(1, AuthMethodType.PASSWORD),
                stepOf(2, AuthMethodType.EMAIL_OTP));
        User user = userMock(userId);

        when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                .thenReturn(Optional.of(session));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flow));
        when(passwordHandler.verify(eq(session), eq(user), any())).thenReturn(MfaStepResult.ok());
        when(mfaSessionRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(enrollmentHealthService.validateEnrollments(any())).thenReturn(Map.of());

        VerifyMfaStepResponse result = service.execute(req("PASSWORD",
                Map.of("password", "secret")));

        assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.OK);
        verify(passwordHandler).verify(eq(session), eq(user), any());
        verify(totpHandler, never()).verify(any(), any(), any());
        verify(faceHandler, never()).verify(any(), any(), any());
        verify(hardwareKeyHandler, never()).verify(any(), any(), any());
    }

    // ============== Tenant Auth-Method enforcement ==============

    @Test
    void rejectsStepWhoseMethodIsDisabledForTenant_andNeverInvokesHandler() {
        UUID userId = UUID.randomUUID();
        UUID flowId = UUID.randomUUID();
        MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 2, 2, "[\"PASSWORD\"]");
        User user = userMock(userId);

        when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                .thenReturn(Optional.of(session));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        // TOTP is explicitly disabled for this session's tenant.
        when(tenantAuthMethodPolicy.isLoginMethodAllowedForTenant(
                session.getTenantId(), AuthMethodType.TOTP)).thenReturn(false);

        assertThatThrownBy(() -> service.execute(req("TOTP", Map.of("code", "123456"))))
                .isInstanceOf(com.fivucsas.identity.domain.exception.AuthMethodDisabledException.class);

        // The handler must NOT run — no verification side-effects for a disabled method.
        verify(totpHandler, never()).verify(any(), any(), any());
        verify(auditLogPort).logMfaStepFailed(eq(userId.toString()), eq("TOTP"),
                eq("auth_method_disabled_for_tenant"), any(), any());
    }

    @Test
    void allowsStepWhenMethodHasNoExplicitDisableRow() {
        UUID userId = UUID.randomUUID();
        UUID flowId = UUID.randomUUID();
        MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 2, 3, "[\"PASSWORD\"]");
        AuthFlow flow = flowOf(flowId,
                stepOf(1, AuthMethodType.PASSWORD),
                stepOf(2, AuthMethodType.TOTP),
                stepOf(3, AuthMethodType.EMAIL_OTP));
        User user = userMock(userId);

        when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                .thenReturn(Optional.of(session));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flow));
        when(totpHandler.verify(eq(session), eq(user), any())).thenReturn(MfaStepResult.ok());
        when(mfaSessionRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(enrollmentHealthService.validateEnrollments(any())).thenReturn(Map.of());
        // No-row default (allow) is the @BeforeEach stub — TOTP proceeds normally.

        service.execute(req("TOTP", Map.of("code", "123456")));

        verify(totpHandler).verify(eq(session), eq(user), any());
    }

    @Test
    void dispatchesToTotpHandler() {
        UUID userId = UUID.randomUUID();
        UUID flowId = UUID.randomUUID();
        MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 2, 3, "[\"PASSWORD\"]");
        AuthFlow flow = flowOf(flowId,
                stepOf(1, AuthMethodType.PASSWORD),
                stepOf(2, AuthMethodType.TOTP),
                stepOf(3, AuthMethodType.EMAIL_OTP));
        User user = userMock(userId);

        when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                .thenReturn(Optional.of(session));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flow));
        when(totpHandler.verify(eq(session), eq(user), any())).thenReturn(MfaStepResult.ok());
        when(mfaSessionRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(enrollmentHealthService.validateEnrollments(any())).thenReturn(Map.of());

        service.execute(req("TOTP", Map.of("code", "123456")));

        verify(totpHandler).verify(eq(session), eq(user), any());
        verify(passwordHandler, never()).verify(any(), any(), any());
    }

    @Test
    void dispatchesToFaceHandler() {
        UUID userId = UUID.randomUUID();
        UUID flowId = UUID.randomUUID();
        MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 2, 3, "[\"PASSWORD\"]");
        AuthFlow flow = flowOf(flowId,
                stepOf(1, AuthMethodType.PASSWORD),
                stepOf(2, AuthMethodType.FACE),
                stepOf(3, AuthMethodType.EMAIL_OTP));
        User user = userMock(userId);

        when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                .thenReturn(Optional.of(session));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flow));
        when(faceHandler.verify(eq(session), eq(user), any())).thenReturn(MfaStepResult.ok());
        when(mfaSessionRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(enrollmentHealthService.validateEnrollments(any())).thenReturn(Map.of());

        service.execute(req("FACE", Map.of("image", "base64data")));

        verify(faceHandler).verify(eq(session), eq(user), any());
    }

    @Test
    void dispatchesToHardwareKeyHandler_andPassesChallengeThrough() {
        UUID userId = UUID.randomUUID();
        UUID flowId = UUID.randomUUID();
        MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 1, 2, "[]");
        AuthFlow flow = flowOf(flowId,
                stepOf(1, AuthMethodType.HARDWARE_KEY),
                stepOf(2, AuthMethodType.EMAIL_OTP));
        User user = userMock(userId);

        when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                .thenReturn(Optional.of(session));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        // CHALLENGE response should short-circuit BEFORE the substitution guard
        // resolves the current step → no AuthFlow lookup expected on this path.
        when(hardwareKeyHandler.verify(eq(session), eq(user), any())).thenReturn(
                MfaStepResult.challenge(Map.of("status", "CHALLENGE",
                        "data", Map.of("challenge", "abc123"))));

        VerifyMfaStepResponse result = service.execute(req("HARDWARE_KEY",
                Map.of("action", "challenge")));

        assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.OK);
        assertThat(result.body()).containsEntry("status", "CHALLENGE");
        verify(hardwareKeyHandler).verify(eq(session), eq(user), any());
        // Challenge path: session NOT advanced, NO audit emitted.
        verify(mfaSessionRepository, never()).save(any());
        verify(auditLogPort, never())
                .logMfaStepCompleted(anyString(), anyString(), anyInt(), anyInt(), anyString(), anyString());
    }

    // ====== OTP exhaustion must surface as 429, not be swallowed into 200 ======

    @Test
    void otpAttemptsExhausted_isRethrown_notSwallowedInto200() {
        // Regression (PR #100 review): the EMAIL_OTP handler throws
        // OtpAttemptsExhaustedException once the per-code attempt budget is
        // burned. The orchestrator MUST let it propagate (→ 429 via
        // GlobalExceptionHandler), NOT collapse it into a generic 200 ERROR.
        UUID userId = UUID.randomUUID();
        UUID flowId = UUID.randomUUID();
        MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 1, 2, "[]");
        AuthFlow flow = flowOf(flowId,
                stepOf(1, AuthMethodType.EMAIL_OTP),
                stepOf(2, AuthMethodType.PASSWORD));
        User user = userMock(userId);

        when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                .thenReturn(Optional.of(session));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flow));
        when(emailOtpHandler.verify(eq(session), eq(user), any()))
                .thenThrow(new OtpAttemptsExhaustedException());

        assertThatThrownBy(() -> service.execute(req("EMAIL_OTP", Map.of("code", "000000"))))
                .isInstanceOf(OtpAttemptsExhaustedException.class);
    }

    // ============== Final-step completion ==============

    @Test
    void finalStep_mintsTokensAndAccumulatesAmr() {
        UUID userId = UUID.randomUUID();
        UUID flowId = UUID.randomUUID();
        // 2-step flow; user is on the LAST step.
        MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 2, 2, "[\"PASSWORD\"]");
        AuthFlow flow = flowOf(flowId,
                stepOf(1, AuthMethodType.PASSWORD),
                stepOf(2, AuthMethodType.TOTP));
        User user = userMock(userId);

        when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                .thenReturn(Optional.of(session));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flow));
        when(totpHandler.verify(eq(session), eq(user), any())).thenReturn(MfaStepResult.ok());
        when(mfaSessionRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        when(tokenGenerator.generateAccessToken(anyString(), any())).thenReturn("access-jwt");
        when(tokenGenerator.getExpirationMillis()).thenReturn(86400000L);
        RefreshToken refresh = org.mockito.Mockito.mock(RefreshToken.class);
        when(refresh.getToken()).thenReturn("refresh-tok");
        when(refreshTokenService.createRefreshToken(any(), any(), any())).thenReturn(refresh);

        VerifyMfaStepResponse result = service.execute(req("TOTP", Map.of("code", "123456")));

        assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.OK);
        assertThat(result.body())
                .containsEntry("status", "AUTHENTICATED")
                .containsEntry("accessToken", "access-jwt")
                .containsEntry("refreshToken", "refresh-tok")
                .containsEntry("expiresIn", 86400000L);

        // RFC 8176 amr claim: PASSWORD ("pwd") + TOTP ("otp"), in completion order.
        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<String>> amrCaptor = ArgumentCaptor.forClass(List.class);
        verify(tokenGenerator).generateAccessToken(eq(user.getEmail()), amrCaptor.capture());
        assertThat(amrCaptor.getValue()).containsExactly("pwd", "otp");

        // MFA_COMPLETE audit emitted with the same amr list.
        verify(auditLogPort).logMfaComplete(eq(userId.toString()), eq(amrCaptor.getValue()),
                eq(CLIENT_IP), eq(UA));
        // Per-step audit MUST NOT fire on the terminal step.
        verify(auditLogPort, never())
                .logMfaStepCompleted(anyString(), anyString(), anyInt(), anyInt(), anyString(), anyString());
    }

    // ============== Mid-flow advancement ==============

    @Test
    void midFlow_advancesStepAndEmitsStepCompletedAudit() {
        UUID userId = UUID.randomUUID();
        UUID flowId = UUID.randomUUID();
        MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 1, 3, "[]");
        AuthFlow flow = flowOf(flowId,
                stepOf(1, AuthMethodType.PASSWORD),
                stepOf(2, AuthMethodType.EMAIL_OTP),
                stepOf(3, AuthMethodType.TOTP));
        User user = userMock(userId);

        when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                .thenReturn(Optional.of(session));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flow));
        when(passwordHandler.verify(eq(session), eq(user), any())).thenReturn(MfaStepResult.ok());
        when(mfaSessionRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(enrollmentHealthService.validateEnrollments(any())).thenReturn(Map.of());

        VerifyMfaStepResponse result = service.execute(req("PASSWORD",
                Map.of("password", "secret")));

        assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.OK);
        assertThat(result.body())
                .containsEntry("status", "STEP_COMPLETED")
                .containsEntry("currentStep", 2)
                .containsEntry("totalSteps", 3);

        // Audit fired for the just-completed step (step 1 of 3).
        verify(auditLogPort).logMfaStepCompleted(eq(userId.toString()), eq("PASSWORD"),
                eq(1), eq(3), eq(CLIENT_IP), eq(UA));
        // No tokens minted mid-flow.
        verify(tokenGenerator, never()).generateAccessToken(anyString(), any());
        verify(refreshTokenService, never()).createRefreshToken(any(), any(), any());
    }

    // ============== Failure path ==============

    @Test
    void handlerFailure_emitsStepFailedAuditAndReturnsFailedStatus() {
        UUID userId = UUID.randomUUID();
        UUID flowId = UUID.randomUUID();
        MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 2, 3, "[\"PASSWORD\"]");
        AuthFlow flow = flowOf(flowId,
                stepOf(1, AuthMethodType.PASSWORD),
                stepOf(2, AuthMethodType.EMAIL_OTP),
                stepOf(3, AuthMethodType.TOTP));
        User user = userMock(userId);

        when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                .thenReturn(Optional.of(session));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flow));
        when(emailOtpHandler.verify(eq(session), eq(user), any())).thenReturn(MfaStepResult.fail());

        VerifyMfaStepResponse result = service.execute(req("EMAIL_OTP", Map.of("code", "wrong")));

        assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.OK);
        assertThat(result.body()).containsEntry("status", "FAILED");
        verify(auditLogPort).logMfaStepFailed(eq(userId.toString()), eq("EMAIL_OTP"),
                eq("invalid_or_expired_otp"), eq(CLIENT_IP), eq(UA));
        // Failed step does NOT advance session — no save expected.
        verify(mfaSessionRepository, never()).save(any());
    }

    @Test
    void execute_WhenFaceHandlerReportsMismatch_ShouldAuditFaceMismatchNotMissingImage() {
        UUID userId = UUID.randomUUID();
        UUID flowId = UUID.randomUUID();
        MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 1, 2, "[]");
        AuthFlow flow = flowOf(flowId,
                stepOf(1, AuthMethodType.FACE),
                stepOf(2, AuthMethodType.FINGERPRINT));
        User user = userMock(userId);

        when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                .thenReturn(Optional.of(session));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flow));
        when(faceHandler.verify(eq(session), eq(user), any()))
                .thenReturn(MfaStepResult.fail(MfaFailureReasons.FACE_MISMATCH));

        // Embedding-path payload: no "image" key, exactly as the browser sends it.
        service.execute(req("FACE", Map.of("embedding", java.util.Collections.nCopies(512, 0.1))));

        verify(auditLogPort).logMfaStepFailed(eq(userId.toString()), eq("FACE"),
                eq(MfaFailureReasons.FACE_MISMATCH), eq(CLIENT_IP), eq(UA));
    }

    @Test
    void execute_WhenFaceEmbeddingFailsWithoutHandlerReason_ShouldNotAuditMissingImage() {
        UUID userId = UUID.randomUUID();
        UUID flowId = UUID.randomUUID();
        MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 1, 2, "[]");
        AuthFlow flow = flowOf(flowId,
                stepOf(1, AuthMethodType.FACE),
                stepOf(2, AuthMethodType.FINGERPRINT));
        User user = userMock(userId);

        when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                .thenReturn(Optional.of(session));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flow));
        when(faceHandler.verify(eq(session), eq(user), any())).thenReturn(MfaStepResult.fail());

        service.execute(req("FACE", Map.of("embedding", java.util.Collections.nCopies(512, 0.1))));

        verify(auditLogPort).logMfaStepFailed(eq(userId.toString()), eq("FACE"),
                eq(MfaFailureReasons.FACE_VERIFICATION_FAILED), eq(CLIENT_IP), eq(UA));
    }

    // ============== Step-binding guard (P1-1) ==============

    @Test
    void offStepMethod_isRejectedAsMethodNotPermitted_beforeHandlerDispatch() {
        // Flow PASSWORD → TOTP, user on step 1 (configured method PASSWORD).
        // Submitting TOTP — a method NOT in step 1's permitted set — must be
        // rejected with METHOD_NOT_PERMITTED (409) BEFORE the handler runs.
        UUID userId = UUID.randomUUID();
        UUID flowId = UUID.randomUUID();
        MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 1, 2, "[]");
        AuthFlow flow = flowOf(flowId,
                stepOf(1, AuthMethodType.PASSWORD),
                stepOf(2, AuthMethodType.TOTP));
        User user = userMock(userId);

        when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                .thenReturn(Optional.of(session));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flow));

        VerifyMfaStepResponse result = service.execute(req("TOTP", Map.of("code", "123456")));

        assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.CONFLICT);
        assertThat(result.body())
                .containsEntry("error", "METHOD_NOT_PERMITTED")
                .containsEntry("currentStep", 1)
                .containsEntry("totalSteps", 2)
                .containsEntry("nextAction", "SWITCH_METHOD")
                .containsKey("permittedMethods");
        // Handler MUST NOT run — no verification side-effect for an off-step method.
        verify(totpHandler, never()).verify(any(), any(), any());
        verify(mfaSessionRepository, never()).save(any());
        verify(auditLogPort).logMfaStepFailed(eq(userId.toString()), eq("TOTP"),
                eq("method_not_permitted_for_step"), eq(CLIENT_IP), eq(UA));
    }

    @Test
    void choiceStep_anyConfiguredAlternative_isPermitted() {
        // CHOICE step offering {TOTP, FACE}; user on step 1. Submitting FACE (an
        // alternative on this step) must NOT trip the step-binding guard.
        UUID userId = UUID.randomUUID();
        UUID flowId = UUID.randomUUID();
        MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 1, 1, "[]");
        AuthFlowStep choiceStep = AuthFlowStep.builder()
                .id(UUID.randomUUID())
                .stepOrder(1)
                .stepType(StepType.CHOICE)
                .alternativeMethods(List.of(methodOf(AuthMethodType.TOTP), methodOf(AuthMethodType.FACE)))
                .isRequired(true)
                .timeoutSeconds(120)
                .maxAttempts(3)
                .allowsDelegation(true)
                .config("{}")
                .build();
        AuthFlow flow = flowOf(flowId, choiceStep);
        User user = userMock(userId);

        when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                .thenReturn(Optional.of(session));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flow));
        when(faceHandler.verify(eq(session), eq(user), any())).thenReturn(MfaStepResult.ok());
        when(mfaSessionRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(tokenGenerator.generateAccessToken(anyString(), any())).thenReturn("jwt");
        when(tokenGenerator.getExpirationMillis()).thenReturn(86400000L);
        RefreshToken refresh = org.mockito.Mockito.mock(RefreshToken.class);
        when(refresh.getToken()).thenReturn("rt");
        when(refreshTokenService.createRefreshToken(any(), any(), any())).thenReturn(refresh);

        VerifyMfaStepResponse result = service.execute(req("FACE", Map.of("image", "base64")));

        assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.OK);
        assertThat(result.body()).doesNotContainKey("error");
        verify(faceHandler).verify(eq(session), eq(user), any());
    }

    // ============== Substitution guard — ported from legacy AuthControllerTest ==============

    @Test
    void retrySameStep_isNotRejectedAsSubstitution() {
        // Flow PASSWORD → EMAIL_OTP → TOTP, user on step 2. Wrong OTP first
        // attempt MUST return status=FAILED (not METHOD_ALREADY_USED): a
        // failed attempt does not add to completedMethods, and EMAIL_OTP IS
        // the configured method at step 2 anyway.
        UUID userId = UUID.randomUUID();
        UUID flowId = UUID.randomUUID();
        MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 2, 3, "[\"PASSWORD\"]");
        AuthFlow flow = flowOf(flowId,
                stepOf(1, AuthMethodType.PASSWORD),
                stepOf(2, AuthMethodType.EMAIL_OTP),
                stepOf(3, AuthMethodType.TOTP));
        User user = userMock(userId);

        when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                .thenReturn(Optional.of(session));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flow));
        when(emailOtpHandler.verify(eq(session), eq(user), any())).thenReturn(MfaStepResult.fail());

        VerifyMfaStepResponse result = service.execute(req("EMAIL_OTP", Map.of("code", "000000")));

        assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.OK);
        assertThat(result.body())
                .containsEntry("status", "FAILED")
                .doesNotContainKey("error");
    }

    @Test
    void substitutionAttempt_isRejected() {
        // Flow PASSWORD → EMAIL_OTP → TOTP, user on step 3 with PASSWORD and
        // EMAIL_OTP completed. Re-submitting EMAIL_OTP for step 3 (configured
        // method TOTP) MUST trip METHOD_ALREADY_USED.
        UUID userId = UUID.randomUUID();
        UUID flowId = UUID.randomUUID();
        MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 3, 3,
                "[\"PASSWORD\",\"EMAIL_OTP\"]");
        AuthFlow flow = flowOf(flowId,
                stepOf(1, AuthMethodType.PASSWORD),
                stepOf(2, AuthMethodType.EMAIL_OTP),
                stepOf(3, AuthMethodType.TOTP));
        User user = userMock(userId);

        when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                .thenReturn(Optional.of(session));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flow));

        VerifyMfaStepResponse result = service.execute(req("EMAIL_OTP", Map.of("code", "123456")));

        // Post-audit 2026-04-24 edge case #4: substitution rejection now returns
        // 409 CONFLICT (not 400) — request is well-formed but conflicts with
        // session state, matching /mfa/switch-method's existing convention.
        assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.CONFLICT);
        assertThat(result.body())
                .containsEntry("error", "METHOD_ALREADY_USED")
                // Edge case #5: recovery context is included so clients don't
                // need a follow-up GET on session state.
                .containsEntry("currentStep", 3)
                .containsEntry("totalSteps", 3)
                .containsEntry("nextAction", "SWITCH_METHOD")
                .containsKey("expectedMethods")
                .containsKey("completedMethods");
        // Guard fires BEFORE handler dispatch.
        verify(emailOtpHandler, never()).verify(any(), any(), any());
    }

    @Test
    void legitimateRepeatedMethod_isAllowed() {
        // Flow PASSWORD → EMAIL_OTP → EMAIL_OTP. User on step 3 (configured
        // method EMAIL_OTP) with PASSWORD + EMAIL_OTP previously completed.
        // The reuse guard must NOT fire because EMAIL_OTP is the expected
        // method at the current step.
        UUID userId = UUID.randomUUID();
        UUID flowId = UUID.randomUUID();
        MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 3, 3,
                "[\"PASSWORD\",\"EMAIL_OTP\"]");
        AuthFlow flow = flowOf(flowId,
                stepOf(1, AuthMethodType.PASSWORD),
                stepOf(2, AuthMethodType.EMAIL_OTP),
                stepOf(3, AuthMethodType.EMAIL_OTP));
        User user = userMock(userId);

        when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                .thenReturn(Optional.of(session));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flow));
        when(emailOtpHandler.verify(eq(session), eq(user), any())).thenReturn(MfaStepResult.ok());
        when(mfaSessionRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(tokenGenerator.generateAccessToken(anyString(), any())).thenReturn("jwt");
        when(tokenGenerator.getExpirationMillis()).thenReturn(86400000L);
        RefreshToken refresh = org.mockito.Mockito.mock(RefreshToken.class);
        when(refresh.getToken()).thenReturn("rt");
        when(refreshTokenService.createRefreshToken(any(), any(), any())).thenReturn(refresh);

        VerifyMfaStepResponse result = service.execute(req("EMAIL_OTP", Map.of("code", "654321")));

        assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.OK);
        assertThat(result.body())
                .doesNotContainKey("error")
                .containsEntry("status", "AUTHENTICATED");
        verify(emailOtpHandler).verify(eq(session), eq(user), any());
    }

    // ============== Envelope validation ==============

    @Test
    void missingSessionToken_isBadRequest() {
        VerifyMfaStepResponse result = service.execute(
                new VerifyMfaStepRequest(null, "EMAIL_OTP", Map.of(), CLIENT_IP, UA));
        assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.BAD_REQUEST);
        assertThat(result.body()).containsEntry("message", "sessionToken is required");
    }

    @Test
    void missingMethod_isBadRequest() {
        VerifyMfaStepResponse result = service.execute(
                new VerifyMfaStepRequest(SESSION_TOKEN, null, Map.of(), CLIENT_IP, UA));
        assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.BAD_REQUEST);
        assertThat(result.body()).containsEntry("message", "method is required");
    }

    @Test
    void unknownMethod_isBadRequest() {
        UUID userId = UUID.randomUUID();
        UUID flowId = UUID.randomUUID();
        MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 1, 2, "[]");
        User user = userMock(userId);
        when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                .thenReturn(Optional.of(session));
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));

        VerifyMfaStepResponse result = service.execute(req("BOGUS_METHOD", Map.of()));
        assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.BAD_REQUEST);
        assertThat(result.body().get("message").toString()).contains("Unknown auth method");
    }

    @Test
    void unknownSession_isUnauthorized() {
        when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                .thenReturn(Optional.empty());

        VerifyMfaStepResponse result = service.execute(req("EMAIL_OTP", Map.of()));
        assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.UNAUTHORIZED);
    }

    @Test
    void registeredHandlerCount_matchesInjectedHandlers() {
        // 5 handlers wired in setUp. Sanity check that constructor de-duplicates
        // by AuthMethodType — adding the same handler twice MUST raise.
        assertThat(service.registeredHandlerCount()).isEqualTo(5);
    }

    // ============== Helpers ==============

    private VerifyMfaStepRequest req(String method, Map<String, Object> data) {
        return new VerifyMfaStepRequest(SESSION_TOKEN, method, data, CLIENT_IP, UA);
    }

    private AuthMethod methodOf(AuthMethodType type) {
        return AuthMethod.builder()
                .id(UUID.randomUUID())
                .type(type)
                .name(type.name())
                .category(AuthMethodCategory.BASIC)
                .platforms(List.of("web"))
                .build();
    }

    private AuthFlowStep stepOf(int order, AuthMethodType type) {
        return AuthFlowStep.builder()
                .id(UUID.randomUUID())
                .stepOrder(order)
                .authMethod(methodOf(type))
                .stepType(StepType.SEQUENTIAL)
                .alternativeMethods(Collections.emptyList())
                .isRequired(true)
                .timeoutSeconds(120)
                .maxAttempts(3)
                .allowsDelegation(true)
                .config("{}")
                .build();
    }

    private AuthFlow flowOf(UUID flowId, AuthFlowStep... steps) {
        return AuthFlow.builder()
                .id(flowId)
                .name("Test Flow")
                .operationType(OperationType.APP_LOGIN)
                .steps(new ArrayList<>(Arrays.asList(steps)))
                .build();
    }

    private MfaSession mfaSessionAt(String sessionToken, UUID userId, UUID flowId,
                                    int currentStep, int totalSteps, String completedMethodsJson) {
        return MfaSession.builder()
                .id(UUID.randomUUID())
                .sessionToken(sessionToken)
                .userId(userId)
                .tenantId(UUID.randomUUID())
                .flowId(flowId)
                .currentStep(currentStep)
                .totalSteps(totalSteps)
                .stepsData(completedMethodsJson)
                .expiresAt(Instant.now().plusSeconds(300))
                .build();
    }

    private User userMock(UUID userId) {
        User user = org.mockito.Mockito.mock(User.class);
        lenient().when(user.getId()).thenReturn(userId);
        lenient().when(user.getEmail()).thenReturn("test@fivucsas.com");
        lenient().when(user.getStatus()).thenReturn(UserStatus.ACTIVE);
        lenient().when(user.getFirstName()).thenReturn("Test");
        lenient().when(user.getLastName()).thenReturn("User");
        lenient().when(user.getCreatedAt()).thenReturn(Instant.now());
        lenient().when(user.getUpdatedAt()).thenReturn(Instant.now());
        lenient().when(user.isActive()).thenReturn(true);
        return user;
    }

    // ─────────────────────────────────────────────────────────────────
    // Sliding MFA-session TTL (2026-06-02): a successful step pushes
    // expiresAt forward (now + STEP_EXTENSION) but never past the absolute
    // ceiling (createdAt + MAX_TTL). Closes the FACE-step "MFA session
    // expired" 401 (the 10-min clock expired mid-flow).
    // ─────────────────────────────────────────────────────────────────

    @Test
    void extendSessionTtl_pushesExpiryForwardOnSuccessfulStep() {
        Instant created = Instant.now().minusSeconds(120); // 2 min into the flow
        MfaSession session = MfaSession.builder()
                .sessionToken("s")
                .userId(UUID.randomUUID())
                .tenantId(UUID.randomUUID())
                .flowId(UUID.randomUUID())
                .currentStep(1)
                .totalSteps(2)
                .createdAt(created)
                // about to expire (90s left) — without the slide a slow FACE
                // step would 401.
                .expiresAt(Instant.now().plusSeconds(90))
                .build();

        VerifyMfaStepService.extendSessionTtl(session);

        // Slid to ~now + 10 min (allow a few seconds of wall-clock slack).
        assertThat(session.getExpiresAt())
                .isAfter(Instant.now().plusSeconds(9 * 60 + 30))
                .isBefore(Instant.now().plusSeconds(10 * 60 + 5));
    }

    @Test
    void extendSessionTtl_neverExceedsAbsoluteCeilingFromCreatedAt() {
        // Session created 28 min ago: the 30-min ceiling leaves only ~2 min,
        // so the 10-min slide must be clamped to createdAt + 30 min.
        Instant created = Instant.now().minusSeconds(28 * 60);
        MfaSession session = MfaSession.builder()
                .sessionToken("s")
                .userId(UUID.randomUUID())
                .tenantId(UUID.randomUUID())
                .flowId(UUID.randomUUID())
                .currentStep(2)
                .totalSteps(3)
                .createdAt(created)
                .expiresAt(Instant.now().plusSeconds(60))
                .build();

        VerifyMfaStepService.extendSessionTtl(session);

        Instant ceiling = created.plusSeconds(30 * 60);
        // Clamped at the ceiling (within a small slack) — not now + 10 min.
        assertThat(session.getExpiresAt())
                .isBeforeOrEqualTo(ceiling)
                .isAfter(ceiling.minusSeconds(5));
    }

    @Test
    void extendSessionTtl_neverShrinksAnAlreadyLaterExpiry() {
        // A session that already has a longer window than the slide would grant
        // must not be shortened.
        Instant created = Instant.now();
        Instant farExpiry = Instant.now().plusSeconds(25 * 60); // well past now+10m
        MfaSession session = MfaSession.builder()
                .sessionToken("s")
                .userId(UUID.randomUUID())
                .tenantId(UUID.randomUUID())
                .flowId(UUID.randomUUID())
                .currentStep(1)
                .totalSteps(2)
                .createdAt(created)
                .expiresAt(farExpiry)
                .build();

        VerifyMfaStepService.extendSessionTtl(session);

        assertThat(session.getExpiresAt()).isEqualTo(farExpiry);
    }

    // ─────────────────────────────────────────────────────────────────
    // Gap Ü2 end-to-end through the orchestrator, with the REAL
    // FaceVerifyMfaStepHandler in ENFORCE: the FACE_IMAGE_REQUIRED challenge is
    // non-terminal (no strike, no completed method, no advance, no TTL slide)
    // and the image re-send completes the step normally.
    // ─────────────────────────────────────────────────────────────────

    @org.junit.jupiter.api.Nested
    class FaceEmbeddingLivenessEnforce {

        private final List<Double> embedding = java.util.Collections.nCopies(512, 0.1);
        private final String image = java.util.Base64.getEncoder().encodeToString("jpeg".getBytes());

        private com.fivucsas.identity.application.port.output.BiometricServicePort bio;

        private VerifyMfaStepService enforcing;

        @BeforeEach
        void wireRealFaceHandler() {
            bio = org.mockito.Mockito.mock(com.fivucsas.identity.application.port.output.BiometricServicePort.class);
            com.fivucsas.identity.application.service.mfa.handler.FaceVerifyMfaStepHandler realFace =
                    new com.fivucsas.identity.application.service.mfa.handler.FaceVerifyMfaStepHandler(
                            bio,
                            new com.fivucsas.identity.application.service.ClientSideEmbeddingPolicy(true, ""),
                            new com.fivucsas.identity.application.service.FaceEmbeddingLivenessPolicy("ENFORCE", ""),
                            auditLogPort);
            enforcing = new VerifyMfaStepService(
                    List.of(passwordHandler, realFace),
                    mfaSessionRepository, userRepository, authFlowRepository,
                    enrollmentHealthService, tokenGenerator, refreshTokenService, auditLogPort,
                    new AvailableMethodsResolver(), tenantAuthMethodPolicy, loginAccountStateGuard,
                    manageDeviceUseCase, transactionRunner);
        }

        private void stubTokens() {
            when(tokenGenerator.generateAccessToken(anyString(), any())).thenReturn("access-jwt");
            when(tokenGenerator.getExpirationMillis()).thenReturn(86400000L);
            RefreshToken refresh = org.mockito.Mockito.mock(RefreshToken.class);
            when(refresh.getToken()).thenReturn("refresh-tok");
            when(refreshTokenService.createRefreshToken(any(), any(), any())).thenReturn(refresh);
            when(mfaSessionRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        }

        @Test
        void passwordThenFace_embeddingGetsChallenge_thenImageAuthenticates() {
            UUID userId = UUID.randomUUID();
            UUID flowId = UUID.randomUUID();
            MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 2, 2, "[\"PASSWORD\"]");
            Instant expiryBefore = session.getExpiresAt();
            AuthFlow flow = flowOf(flowId,
                    stepOf(1, AuthMethodType.PASSWORD),
                    stepOf(2, AuthMethodType.FACE));
            User user = userMock(userId);
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                    .thenReturn(Optional.of(session));
            when(userRepository.findById(userId)).thenReturn(Optional.of(user));
            when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flow));

            // 1) embedding without a liveness factor → non-terminal challenge
            VerifyMfaStepResponse first = enforcing.execute(req("FACE", Map.of("embedding", embedding)));

            assertThat(first.status()).isEqualTo(VerifyMfaStepResponse.Status.OK);
            assertThat(first.body())
                    .containsEntry("status", "FACE_IMAGE_REQUIRED")
                    .containsEntry("requiredInput", "image")
                    .containsEntry("currentStep", 2)
                    .containsEntry("totalSteps", 2);
            assertThat(session.getCurrentStep()).isEqualTo(2);
            assertThat(session.getCompletedMethods()).containsExactly("PASSWORD");
            assertThat(session.getExpiresAt()).isEqualTo(expiryBefore);
            assertThat(session.isCompleted()).isFalse();
            verify(loginAccountStateGuard, never()).recordFailedAttempt(any(), any(), any(), any());
            verify(auditLogPort, never()).logMfaStepFailed(any(), any(), any(), any(), any());
            verify(mfaSessionRepository, never()).save(any());
            verify(bio, never()).verifyEmbedding(any(), any(), any());

            // 2) the same step re-sent with the image → bio PAD + match → AUTHENTICATED
            stubTokens();
            when(bio.verifyFace(eq(userId), any())).thenReturn(Map.of("verified", true));

            VerifyMfaStepResponse second = enforcing.execute(req("FACE", Map.of("image", image)));

            assertThat(second.body()).containsEntry("status", "AUTHENTICATED");
            assertThat(second.body().get("status")).isNotEqualTo("METHOD_ALREADY_USED");
            @SuppressWarnings("unchecked")
            ArgumentCaptor<List<String>> amr = ArgumentCaptor.forClass(List.class);
            verify(tokenGenerator).generateAccessToken(anyString(), amr.capture());
            assertThat(amr.getValue()).containsExactly("pwd", "face");
            verify(loginAccountStateGuard, never()).recordFailedAttempt(any(), any(), any(), any());
            verify(auditLogPort).logSecurityEvent(eq(userId.toString()), eq("FACE_IMAGE_REQUIRED"), any(), anyString());
        }

        private MfaSession puzzleThenFaceSession(UUID userId, UUID flowId, String pinnedDigest) {
            MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 2, 2, "[\"PUZZLE\"]");
            session.setLivenessEmbeddingSha256(pinnedDigest);
            AuthFlow flow = flowOf(flowId,
                    stepOf(1, AuthMethodType.PUZZLE),
                    stepOf(2, AuthMethodType.FACE));
            User user = userMock(userId);
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                    .thenReturn(Optional.of(session));
            when(userRepository.findById(userId)).thenReturn(Optional.of(user));
            when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flow));
            return session;
        }

        @Test
        void boundPuzzleThenFace_sameEmbedding_staysOnEmbeddingPath_andIsAudited() {
            UUID userId = UUID.randomUUID();
            puzzleThenFaceSession(userId, UUID.randomUUID(), LivenessEmbeddingDigest.sha256Hex(embedding));
            stubTokens();
            when(bio.verifyEmbedding(any(), eq(userId), eq(embedding))).thenReturn(Map.of("verified", true));

            VerifyMfaStepResponse result = enforcing.execute(req("FACE", Map.of("embedding", embedding)));

            assertThat(result.body()).containsEntry("status", "AUTHENTICATED");
            verify(bio).verifyEmbedding(any(), eq(userId), eq(embedding));
            verify(bio, never()).verifyFace(any(), any());
            verify(auditLogPort).logSecurityEvent(eq(userId.toString()), eq("FACE_EMBEDDING_PAIRED"), any(),
                    org.mockito.ArgumentMatchers.contains("pairing=PAIRED"));
        }

        @Test
        void livenessOnlyPuzzleThenFace_isUnpaired_getsChallenge() {
            // The review scenario: a PUZZLE without identity binding proves only that
            // SOME live person did it; it must not unlock the embedding path.
            UUID userId = UUID.randomUUID();
            MfaSession session = puzzleThenFaceSession(userId, UUID.randomUUID(), null);

            VerifyMfaStepResponse result = enforcing.execute(req("FACE", Map.of("embedding", embedding)));

            assertThat(result.body()).containsEntry("status", "FACE_IMAGE_REQUIRED");
            assertThat(session.getCompletedMethods()).containsExactly("PUZZLE");
            verify(bio, never()).verifyEmbedding(any(), any(), any());
        }

        @Test
        void boundPuzzleThenFace_differentEmbedding_isUnpaired_getsChallenge() {
            // Attacker passes the PUZZLE with their own live face, then sends the
            // victim's embedding (from a photo) on the FACE step.
            UUID userId = UUID.randomUUID();
            puzzleThenFaceSession(userId, UUID.randomUUID(),
                    LivenessEmbeddingDigest.sha256Hex(List.of(0.9, 0.8, 0.7)));

            VerifyMfaStepResponse result = enforcing.execute(req("FACE", Map.of("embedding", embedding)));

            assertThat(result.body()).containsEntry("status", "FACE_IMAGE_REQUIRED");
            verify(bio, never()).verifyEmbedding(any(), any(), any());
            verify(auditLogPort).logSecurityEvent(eq(userId.toString()), eq("FACE_IMAGE_REQUIRED"), any(),
                    org.mockito.ArgumentMatchers.contains("pairing=EMBEDDING_MISMATCH"));
        }

        @Test
        void nonAttestedBoundPuzzleThenFace_sameEmbedding_isNotLivenessBacked_getsChallenge() {
            // Review finding: the non-attested binding check compares client data with
            // client data, so a modified client can do the PUZZLE with its own live face
            // and send a photo-derived embedding E as data.embedding. The identity match
            // on E passes. E must NOT then count as liveness-backed on the FACE step.
            UUID userId = UUID.randomUUID();
            UUID flowId = UUID.randomUUID();
            List<Double> photoEmbedding = new ArrayList<>();
            for (int i = 0; i < 512; i++) {
                photoEmbedding.add(i / 1000.0);
            }
            MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 1, 2, "[]");
            AuthFlowStep puzzleStep = AuthFlowStep.builder()
                    .id(UUID.randomUUID())
                    .stepOrder(1)
                    .authMethod(methodOf(AuthMethodType.PUZZLE))
                    .stepType(StepType.SEQUENTIAL)
                    .alternativeMethods(Collections.emptyList())
                    .isRequired(true)
                    .timeoutSeconds(120)
                    .maxAttempts(3)
                    .allowsDelegation(true)
                    .config("{\"puzzleConfig\":{\"alsoMatchFaceIdentity\":true}}")
                    .build();
            AuthFlow flow = flowOf(flowId, puzzleStep, stepOf(2, AuthMethodType.FACE));
            User user = userMock(userId);
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                    .thenReturn(Optional.of(session));
            when(userRepository.findById(userId)).thenReturn(Optional.of(user));
            when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flow));
            lenient().when(mfaSessionRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            lenient().when(enrollmentHealthService.validateEnrollments(any())).thenReturn(Map.of());

            com.fivucsas.identity.application.port.output.PuzzleSessionGuardPort guard =
                    org.mockito.Mockito.mock(com.fivucsas.identity.application.port.output.PuzzleSessionGuardPort.class);
            lenient().when(guard.traceContractFor(anyString()))
                    .thenReturn(Optional.of(com.fivucsas.identity.application.port.output.PuzzleSessionGuardPort.CONTRACT_V1));
            com.fivucsas.identity.application.service.mfa.handler.PuzzleVerifyMfaStepHandler realPuzzle =
                    new com.fivucsas.identity.application.service.mfa.handler.PuzzleVerifyMfaStepHandler(
                            bio, authFlowRepository,
                            new com.fivucsas.identity.application.service.ClientSideEmbeddingPolicy(true, ""),
                            guard, transactionRunner);
            com.fivucsas.identity.application.service.mfa.handler.FaceVerifyMfaStepHandler realFace =
                    new com.fivucsas.identity.application.service.mfa.handler.FaceVerifyMfaStepHandler(
                            bio,
                            new com.fivucsas.identity.application.service.ClientSideEmbeddingPolicy(true, ""),
                            new com.fivucsas.identity.application.service.FaceEmbeddingLivenessPolicy("ENFORCE", ""),
                            auditLogPort);
            VerifyMfaStepService puzzleThenFace = new VerifyMfaStepService(
                    List.of(realPuzzle, realFace),
                    mfaSessionRepository, userRepository, authFlowRepository,
                    enrollmentHealthService, tokenGenerator, refreshTokenService, auditLogPort,
                    new AvailableMethodsResolver(), tenantAuthMethodPolicy, loginAccountStateGuard,
                    manageDeviceUseCase, transactionRunner);
            when(bio.getPuzzleVerdictWithBinding(anyString(), eq(userId), any(), any()))
                    .thenReturn(Map.of("verified", true));
            when(bio.verifyEmbedding(any(), eq(userId), eq(photoEmbedding)))
                    .thenReturn(Map.of("verified", true));

            // 1) PUZZLE with own live face + photo-derived embedding: the step passes.
            VerifyMfaStepResponse puzzle = puzzleThenFace.execute(req("PUZZLE",
                    Map.of("puzzle_session_id", "tok_puzzle", "embedding", photoEmbedding)));
            assertThat(puzzle.status()).isEqualTo(VerifyMfaStepResponse.Status.OK);
            assertThat(session.getCompletedMethods()).containsExactly("PUZZLE");
            assertThat(session.getLivenessEmbeddingSha256()).isNull();

            // 2) FACE with the SAME vector: not paired, challenged for an image.
            VerifyMfaStepResponse face = puzzleThenFace.execute(req("FACE", Map.of("embedding", photoEmbedding)));

            assertThat(face.body()).containsEntry("status", "FACE_IMAGE_REQUIRED");
            verify(bio, times(1)).verifyEmbedding(any(), any(), any());
            verify(auditLogPort, never()).logSecurityEvent(any(), eq("FACE_EMBEDDING_PAIRED"), any(), any());
            verify(auditLogPort).logSecurityEvent(eq(userId.toString()), eq("FACE_IMAGE_REQUIRED"), any(),
                    org.mockito.ArgumentMatchers.contains("pairing=PUZZLE_NOT_BOUND"));
        }

        @Test
        void imageResend_spoofDetected_failsAndRecordsStrike() {
            UUID userId = UUID.randomUUID();
            UUID flowId = UUID.randomUUID();
            MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 2, 2, "[\"PASSWORD\"]");
            AuthFlow flow = flowOf(flowId,
                    stepOf(1, AuthMethodType.PASSWORD),
                    stepOf(2, AuthMethodType.FACE));
            User user = userMock(userId);
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                    .thenReturn(Optional.of(session));
            when(userRepository.findById(userId)).thenReturn(Optional.of(user));
            when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flow));

            VerifyMfaStepResponse first = enforcing.execute(req("FACE", Map.of("embedding", embedding)));
            assertThat(first.body()).containsEntry("status", "FACE_IMAGE_REQUIRED");

            when(bio.verifyFace(eq(userId), any())).thenReturn(Map.of("error_code", "SPOOF_DETECTED"));
            VerifyMfaStepResponse second = enforcing.execute(req("FACE", Map.of("image", image)));

            assertThat(second.body()).containsEntry("status", "FAILED");
            assertThat(session.getCompletedMethods()).containsExactly("PASSWORD");
            verify(loginAccountStateGuard, times(1)).recordReservedFailure(eq(userId), any(), any(), eq(CLIENT_IP), any());
            verify(loginAccountStateGuard, never()).recordFailedAttempt(any(), any(), any(), any());
        }
    }

    // ─────────────────────────────────────────────────────────────────
    // Connection use (#285): the step never holds a transaction while it
    // waits for a second connection (REQUIRES_NEW audit, strike counter,
    // device upsert) or for the biometric-processor over HTTP.
    // ─────────────────────────────────────────────────────────────────

    @org.junit.jupiter.api.Nested
    class ConnectionBudget {

        private final UUID userId = UUID.randomUUID();
        private final UUID flowId = UUID.randomUUID();
        private final List<String> calls = new ArrayList<>();
        private User user;

        @BeforeEach
        void stubUser() {
            user = userMock(userId);
            when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        }

        private void record(String call) {
            calls.add(call + ":" + transactionManager.openTransactions());
        }

        private void stubTokensAndSideEffects() {
            when(mfaSessionRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            lenient().when(tokenGenerator.generateAccessToken(anyString(), any())).thenReturn("access-jwt");
            RefreshToken refresh = org.mockito.Mockito.mock(RefreshToken.class);
            lenient().when(refresh.getToken()).thenReturn("refresh-tok");
            lenient().when(refreshTokenService.createRefreshToken(any(), any(), any())).thenReturn(refresh);
            lenient().doAnswer(inv -> recordNull("recordSuccess"))
                    .when(loginAccountStateGuard).recordSuccess(any(), any());
            lenient().doAnswer(inv -> recordNull("recordFlowCompleted"))
                    .when(loginAccountStateGuard).recordFlowCompleted(any());
            lenient().doAnswer(inv -> recordNull("logMfaComplete"))
                    .when(auditLogPort).logMfaComplete(any(), any(), any(), any());
            lenient().doAnswer(inv -> recordNull("recordLoginDevice"))
                    .when(manageDeviceUseCase).recordLoginDevice(any(), any());
            lenient().doAnswer(inv -> recordNull("logMfaStepCompleted"))
                    .when(auditLogPort).logMfaStepCompleted(any(), any(), anyInt(), anyInt(), any(), any());
            lenient().when(enrollmentHealthService.validateEnrollments(userId)).thenAnswer(inv -> {
                record("validateEnrollments");
                return Map.of();
            });
        }

        private Object recordNull(String call) {
            record(call);
            return null;
        }

        @Test
        void execute_WhenARemoteFactorCompletesTheFlow_ShouldVerifyAndWriteSideEffectsWithNoTransactionOpen() {
            MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 2, 2, "[\"PASSWORD\"]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN)).thenReturn(Optional.of(session));
            when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(
                    flowOf(flowId, stepOf(1, AuthMethodType.PASSWORD), stepOf(2, AuthMethodType.FACE))));
            when(faceHandler.callsRemoteService()).thenReturn(true);
            when(faceHandler.verify(any(), eq(user), any())).thenAnswer(inv -> {
                record("verify");
                return MfaStepResult.ok();
            });
            stubTokensAndSideEffects();

            VerifyMfaStepResponse result = service.execute(req("FACE", Map.of("image", "base64data")));

            assertThat(result.body()).containsEntry("status", "AUTHENTICATED");
            assertThat(calls).containsExactly("verify:0", "recordSuccess:0", "recordFlowCompleted:0",
                    "logMfaComplete:0", "recordLoginDevice:0");
            // Gate transaction, then the transaction that applies the verified result.
            assertThat(transactionManager.events()).containsExactly("begin", "commit", "begin", "commit");
            assertThat(session.isCompleted()).isTrue();
        }

        @Test
        void execute_WhenALocalFactorAdvancesTheFlow_ShouldProbeEnrollmentsAndAuditWithNoTransactionOpen() {
            MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 1, 3, "[]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN)).thenReturn(Optional.of(session));
            when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flowOf(flowId,
                    stepOf(1, AuthMethodType.TOTP), stepOf(2, AuthMethodType.FACE), stepOf(3, AuthMethodType.PASSWORD))));
            when(totpHandler.verify(any(), eq(user), any())).thenAnswer(inv -> {
                record("verify");
                return MfaStepResult.ok();
            });
            stubTokensAndSideEffects();

            VerifyMfaStepResponse result = service.execute(req("TOTP", Map.of("code", "123456")));

            assertThat(result.body()).containsEntry("status", "STEP_COMPLETED").containsEntry("currentStep", 2);
            // A local factor verifies inside the step transaction (it holds the session
            // row lock, one connection); everything that needs a second connection or
            // the network runs after it.
            assertThat(calls).containsExactly("verify:1", "recordSuccess:0", "validateEnrollments:0",
                    "logMfaStepCompleted:0");
        }

        @Test
        void execute_WhenAFactorFails_ShouldRecordTheStrikeAndAuditAfterTheTransactionEnded() {
            MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 2, 2, "[\"PASSWORD\"]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN)).thenReturn(Optional.of(session));
            when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(
                    flowOf(flowId, stepOf(1, AuthMethodType.PASSWORD), stepOf(2, AuthMethodType.FACE))));
            when(faceHandler.callsRemoteService()).thenReturn(true);
            when(faceHandler.verify(any(), eq(user), any())).thenReturn(MfaStepResult.fail());
            doAnswer(inv -> recordNull("logMfaStepFailed"))
                    .when(auditLogPort).logMfaStepFailed(any(), any(), any(), any(), any());
            doAnswer(inv -> {
                record("reserveAttempt");
                return null;
            }).when(loginAccountStateGuard).reserveAttempt(eq(userId), eq(AuthMethodType.FACE), any(), eq(CLIENT_IP),
                    any(com.fivucsas.identity.application.service.transaction.DeferredEffects.class));
            when(loginAccountStateGuard.recordReservedFailure(eq(userId), eq(AuthMethodType.FACE), any(),
                    eq(CLIENT_IP), any(com.fivucsas.identity.application.service.transaction.DeferredEffects.class)))
                    .thenAnswer(inv -> {
                record("recordReservedFailure");
                return false;
            });

            VerifyMfaStepResponse result = service.execute(req("FACE", Map.of("image", "base64data")));

            assertThat(result.body()).containsEntry("status", "FAILED");
            assertThat(calls).containsExactly("reserveAttempt:1", "recordReservedFailure:1", "logMfaStepFailed:0");
            verify(loginAccountStateGuard, never()).releaseAttempt(any(), any());
            verify(loginAccountStateGuard, never()).recordFailedAttempt(any(), any(), any(), any());
        }

        @Test
        void execute_WhenTheAccountGateRuns_ShouldHandItTheStepTransactionsDeferredEffects() {
            MfaSession session = mfaSessionAt(SESSION_TOKEN, userId, flowId, 2, 2, "[\"PASSWORD\"]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN)).thenReturn(Optional.of(session));
            doAnswer(inv -> {
                record("enforceLoginAllowed");
                throw new com.fivucsas.identity.domain.exception.AccountLockedException(60L);
            }).when(loginAccountStateGuard).enforceLoginAllowed(eq(user), any(), eq(CLIENT_IP),
                    any(com.fivucsas.identity.application.service.transaction.DeferredEffects.class));

            assertThatThrownBy(() -> service.execute(req("FACE", Map.of("image", "base64data"))))
                    .isInstanceOf(com.fivucsas.identity.domain.exception.AccountLockedException.class);

            assertThat(calls).containsExactly("enforceLoginAllowed:1");
            assertThat(transactionManager.events()).containsExactly("begin", "rollback");
        }

        @Test
        void execute_WhenAnotherRequestAdvancedTheSessionDuringRemoteVerification_ShouldNotApplyTheResult() {
            // FACE is the method of both step 2 and step 3, so every guard passes again on
            // the advanced session; only the progress check stops a double credit.
            MfaSession atGate = mfaSessionAt(SESSION_TOKEN, userId, flowId, 2, 3, "[\"PASSWORD\"]");
            MfaSession advancedMeanwhile = MfaSession.builder()
                    .id(atGate.getId())
                    .sessionToken(SESSION_TOKEN)
                    .userId(userId)
                    .tenantId(atGate.getTenantId())
                    .flowId(flowId)
                    .currentStep(3)
                    .totalSteps(3)
                    .stepsData("[\"PASSWORD\",\"FACE\"]")
                    .expiresAt(Instant.now().plusSeconds(300))
                    .build();
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                    .thenReturn(Optional.of(atGate), Optional.of(advancedMeanwhile));
            when(authFlowRepository.findById(flowId)).thenReturn(Optional.of(flowOf(flowId,
                    stepOf(1, AuthMethodType.PASSWORD), stepOf(2, AuthMethodType.FACE), stepOf(3, AuthMethodType.FACE))));
            when(faceHandler.callsRemoteService()).thenReturn(true);
            when(faceHandler.verify(any(), eq(user), any())).thenReturn(MfaStepResult.ok());

            VerifyMfaStepResponse result = service.execute(req("FACE", Map.of("image", "base64data")));

            assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.CONFLICT);
            assertThat(result.body()).containsEntry("error", "STEP_ALREADY_PROCESSED");
            assertThat(advancedMeanwhile.getCurrentStep()).isEqualTo(3);
            verify(mfaSessionRepository, never()).save(any());
            verify(loginAccountStateGuard, never()).recordSuccess(any(), any());
            verify(loginAccountStateGuard).releaseAttempt(eq(userId), eq(AuthMethodType.FACE));
            verify(faceHandler, times(1)).verify(any(), any(), any());
        }
    }

    // ─────────────────────────────────────────────────────────────────
    // Attempt reservation + verdict settlement (review repair):
    // the attempt is reserved atomically in the first transaction before
    // any remote call; a proven success or no-guess technical failure
    // gives it back; a consumed valid code that could not be applied is
    // audited, not punished; a timeout or crash keeps the strike.
    // ─────────────────────────────────────────────────────────────────

    @org.junit.jupiter.api.Nested
    class AttemptReservationSettlement {

        private final UUID rUserId = UUID.randomUUID();
        private final UUID rFlowId = UUID.randomUUID();
        private User rUser;

        @BeforeEach
        void setUpReservation() {
            rUser = userMock(rUserId);
            lenient().when(userRepository.findById(rUserId)).thenReturn(Optional.of(rUser));
            lenient().when(authFlowRepository.findById(rFlowId)).thenReturn(Optional.of(flowOf(rFlowId,
                    stepOf(1, AuthMethodType.PASSWORD), stepOf(2, AuthMethodType.FACE))));
            lenient().when(mfaSessionRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            lenient().when(enrollmentHealthService.validateEnrollments(rUserId)).thenReturn(Map.of());
        }

        private MfaSession sessionAtStep(int step, int total, String completed) {
            return mfaSessionAt(SESSION_TOKEN, rUserId, rFlowId, step, total, completed);
        }

        private MfaSession copySession(MfaSession source, Instant expiresAt, String completed,
                                       UUID userId, UUID tenantId) {
            return MfaSession.builder()
                    .id(source.getId())
                    .sessionToken(source.getSessionToken())
                    .userId(userId)
                    .tenantId(tenantId)
                    .flowId(source.getFlowId())
                    .currentStep(source.getCurrentStep())
                    .totalSteps(source.getTotalSteps())
                    .stepsData(completed)
                    .expiresAt(expiresAt)
                    .build();
        }

        private void stubFaceRemote(MfaStepResult result) {
            when(faceHandler.callsRemoteService()).thenReturn(true);
            when(faceHandler.verify(any(), any(), any())).thenReturn(result);
        }

        @Test
        void remoteSuccess_reservesInTheFirstTransaction_verifiesWithNoTransaction_andAppliesOnce() {
            MfaSession session = sessionAtStep(2, 3, "[\"PASSWORD\"]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN)).thenReturn(Optional.of(session));
            when(authFlowRepository.findById(rFlowId)).thenReturn(Optional.of(flowOf(rFlowId,
                    stepOf(1, AuthMethodType.PASSWORD), stepOf(2, AuthMethodType.FACE),
                    stepOf(3, AuthMethodType.FACE))));
            stubFaceRemote(MfaStepResult.ok());
            List<String> calls = new ArrayList<>();
            doAnswer(inv -> {
                calls.add("reserve:" + transactionManager.openTransactions());
                return null;
            }).when(loginAccountStateGuard).reserveAttempt(eq(rUserId), eq(AuthMethodType.FACE), any(),
                    eq(CLIENT_IP), any(com.fivucsas.identity.application.service.transaction.DeferredEffects.class));
            when(faceHandler.verify(any(), eq(rUser), any())).thenAnswer(inv -> {
                calls.add("verify:" + transactionManager.openTransactions());
                return MfaStepResult.ok();
            });

            VerifyMfaStepResponse result = service.execute(req("FACE", Map.of("image", "base64data")));

            assertThat(result.body()).containsEntry("status", "STEP_COMPLETED");
            assertThat(calls).containsExactly("reserve:1", "verify:0");
            verify(loginAccountStateGuard).recordSuccess(eq(rUserId), eq(AuthMethodType.FACE));
            verify(loginAccountStateGuard, never()).releaseAttempt(any(), any());
            verify(loginAccountStateGuard, never()).recordReservedFailure(any(), any(), any(), any(), any());
            assertThat(session.getCurrentStep()).isEqualTo(3);
        }

        @Test
        void remoteWrongGuess_keepsTheReservedStrike_andNeverReleases() {
            MfaSession session = sessionAtStep(2, 2, "[\"PASSWORD\"]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN)).thenReturn(Optional.of(session));
            stubFaceRemote(MfaStepResult.fail());

            VerifyMfaStepResponse result = service.execute(req("FACE", Map.of("image", "base64data")));

            assertThat(result.body()).containsEntry("status", "FAILED");
            verify(loginAccountStateGuard).reserveAttempt(eq(rUserId), eq(AuthMethodType.FACE), any(),
                    eq(CLIENT_IP), any(com.fivucsas.identity.application.service.transaction.DeferredEffects.class));
            verify(loginAccountStateGuard).recordReservedFailure(eq(rUserId), eq(AuthMethodType.FACE), any(),
                    eq(CLIENT_IP), any(com.fivucsas.identity.application.service.transaction.DeferredEffects.class));
            verify(loginAccountStateGuard, never()).releaseAttempt(any(), any());
            verify(loginAccountStateGuard, never()).recordSuccess(any(), any());
        }

        @Test
        void remoteTimeoutKeepsTheReservation_andNeverPasses() {
            MfaSession session = sessionAtStep(2, 2, "[\"PASSWORD\"]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN)).thenReturn(Optional.of(session));
            when(faceHandler.callsRemoteService()).thenReturn(true);
            when(faceHandler.verify(any(), any(), any()))
                    .thenThrow(new RuntimeException(new java.net.SocketTimeoutException("bio timeout")));

            VerifyMfaStepResponse result = service.execute(req("FACE", Map.of("image", "base64data")));

            assertThat(result.body()).containsEntry("status", "ERROR");
            verify(loginAccountStateGuard).reserveAttempt(eq(rUserId), eq(AuthMethodType.FACE), any(),
                    eq(CLIENT_IP), any(com.fivucsas.identity.application.service.transaction.DeferredEffects.class));
            verify(loginAccountStateGuard, never()).releaseAttempt(any(), any());
            verify(loginAccountStateGuard, never()).recordSuccess(any(), any());
            assertThat(session.getCompletedMethods()).containsExactly("PASSWORD");
        }

        @Test
        void remoteAnswerWithoutAVerdict_keepsTheStrike() {
            MfaSession session = sessionAtStep(2, 2, "[\"PASSWORD\"]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN)).thenReturn(Optional.of(session));
            stubFaceRemote(MfaStepResult.fail(
                    com.fivucsas.identity.application.service.mfa.MfaFailureReasons.FACE_VERIFIER_NO_VERDICT));

            VerifyMfaStepResponse result = service.execute(req("FACE", Map.of("image", "base64data")));

            assertThat(result.body()).containsEntry("status", "FAILED");
            verify(loginAccountStateGuard).recordReservedFailure(eq(rUserId), eq(AuthMethodType.FACE), any(),
                    eq(CLIENT_IP), any(com.fivucsas.identity.application.service.transaction.DeferredEffects.class));
            verify(loginAccountStateGuard, never()).releaseAttempt(any(), any());
        }

        @Test
        void remoteOutage_givesTheReservationBack_andAsksToRetry() {
            MfaSession session = sessionAtStep(2, 2, "[\"PASSWORD\"]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN)).thenReturn(Optional.of(session));
            stubFaceRemote(MfaStepResult.unavailable());

            VerifyMfaStepResponse result = service.execute(req("FACE", Map.of("image", "base64data")));

            assertThat(result.body()).containsEntry("error", "VERIFIER_UNAVAILABLE").containsEntry("retryable", true);
            verify(loginAccountStateGuard).releaseAttempt(rUserId, AuthMethodType.FACE);
            verify(loginAccountStateGuard, never()).recordReservedFailure(any(), any(), any(), any(), any());
        }

        @Test
        void remoteNonTerminalChallenge_givesTheReservationBack() {
            MfaSession session = sessionAtStep(2, 2, "[\"PASSWORD\"]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN)).thenReturn(Optional.of(session));
            stubFaceRemote(MfaStepResult.challenge(Map.of("status", "FACE_IMAGE_REQUIRED")));

            VerifyMfaStepResponse result = service.execute(req("FACE", Map.of("embedding", java.util.Collections.nCopies(512, 0.1))));

            assertThat(result.body()).containsEntry("status", "FACE_IMAGE_REQUIRED");
            verify(loginAccountStateGuard).releaseAttempt(rUserId, AuthMethodType.FACE);
            verify(loginAccountStateGuard, never()).recordSuccess(any(), any());
        }

        @Test
        void secondTransactionFailureAfterAValidCode_audits_givesBack_andReturnsRetryableError() {
            MfaSession atGate = sessionAtStep(2, 2, "[\"PASSWORD\"]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                    .thenReturn(Optional.of(atGate))
                    .thenThrow(new RuntimeException("database unavailable"));
            stubFaceRemote(MfaStepResult.ok());

            VerifyMfaStepResponse result = service.execute(req("FACE", Map.of("image", "base64data")));

            assertThat(result.body())
                    .containsEntry("status", "ERROR")
                    .containsEntry("error", "STEP_NOT_APPLIED")
                    .containsEntry("retryable", true);
            verify(loginAccountStateGuard).releaseAttempt(rUserId, AuthMethodType.FACE);
            verify(loginAccountStateGuard, never()).recordReservedFailure(any(), any(), any(), any(), any());
            verify(loginAccountStateGuard, never()).recordSuccess(any(), any());
            verify(auditLogPort).logMfaStepFailed(eq(rUserId.toString()), eq("FACE"),
                    eq("valid_code_not_applied_apply_failed"), eq(CLIENT_IP), eq(UA));
            verify(mfaSessionRepository, never()).save(any());
        }

        @Test
        void secondTransactionFailureAfterAWrongGuess_keepsTheStrike() {
            MfaSession atGate = sessionAtStep(2, 2, "[\"PASSWORD\"]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                    .thenReturn(Optional.of(atGate))
                    .thenThrow(new RuntimeException("database unavailable"));
            stubFaceRemote(MfaStepResult.fail());

            VerifyMfaStepResponse result = service.execute(req("FACE", Map.of("image", "base64data")));

            assertThat(result.body()).containsEntry("status", "ERROR");
            verify(loginAccountStateGuard, never()).releaseAttempt(any(), any());
            verify(loginAccountStateGuard, never()).recordSuccess(any(), any());
        }

        @Test
        void sessionExpiredBetweenTransactions_neverPasses_audits_andGivesBackTheValidCodeReservation() {
            MfaSession atGate = sessionAtStep(2, 2, "[\"PASSWORD\"]");
            MfaSession expiredNow = copySession(atGate, Instant.now().minusSeconds(1),
                    "[\"PASSWORD\"]", rUserId, atGate.getTenantId());
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                    .thenReturn(Optional.of(atGate), Optional.of(expiredNow));
            stubFaceRemote(MfaStepResult.ok());

            VerifyMfaStepResponse result = service.execute(req("FACE", Map.of("image", "base64data")));

            assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.UNAUTHORIZED);
            verify(mfaSessionRepository).delete(expiredNow);
            verify(loginAccountStateGuard).releaseAttempt(rUserId, AuthMethodType.FACE);
            verify(loginAccountStateGuard, never()).recordSuccess(any(), any());
            verify(auditLogPort).logMfaStepFailed(eq(rUserId.toString()), eq("FACE"),
                    eq("valid_code_not_applied_session_invalid"), eq(CLIENT_IP), eq(UA));
        }

        @Test
        void sessionCancelledBetweenTransactions_neverPasses_andGivesBackTheValidCodeReservation() {
            MfaSession atGate = sessionAtStep(2, 2, "[\"PASSWORD\"]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                    .thenReturn(Optional.of(atGate), Optional.empty());
            stubFaceRemote(MfaStepResult.ok());

            VerifyMfaStepResponse result = service.execute(req("FACE", Map.of("image", "base64data")));

            assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.UNAUTHORIZED);
            verify(loginAccountStateGuard).releaseAttempt(rUserId, AuthMethodType.FACE);
            verify(loginAccountStateGuard, never()).recordSuccess(any(), any());
            verify(mfaSessionRepository, never()).save(any());
        }

        @Test
        void anotherUsersOrTenantsSessionBetweenTransactions_neverPasses_andNeverPaysTheOtherUser() {
            MfaSession atGate = sessionAtStep(2, 2, "[\"PASSWORD\"]");
            UUID otherUser = UUID.randomUUID();
            MfaSession otherSession = copySession(atGate, Instant.now().plusSeconds(300),
                    "[\"PASSWORD\"]", otherUser, UUID.randomUUID());
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                    .thenReturn(Optional.of(atGate), Optional.of(otherSession));
            stubFaceRemote(MfaStepResult.ok());

            VerifyMfaStepResponse result = service.execute(req("FACE", Map.of("image", "base64data")));

            assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.UNAUTHORIZED);
            verify(loginAccountStateGuard).releaseAttempt(rUserId, AuthMethodType.FACE);
            verify(loginAccountStateGuard, never()).releaseAttempt(eq(otherUser), any());
            verify(loginAccountStateGuard, never()).recordSuccess(any(), any());
            verify(mfaSessionRepository, never()).save(any());
            assertThat(otherSession.getCompletedMethods()).containsExactly("PASSWORD");
        }

        @Test
        void localFactor_reservesBeforeVerifying_andAJudgedFailureKeepsTheStrike() {
            MfaSession session = sessionAtStep(1, 2, "[]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN)).thenReturn(Optional.of(session));
            when(passwordHandler.verify(any(), any(), any())).thenReturn(MfaStepResult.fail());
            List<String> calls = new ArrayList<>();
            doAnswer(inv -> {
                calls.add("reserve:" + transactionManager.openTransactions());
                return null;
            }).when(loginAccountStateGuard).reserveAttempt(eq(rUserId), eq(AuthMethodType.PASSWORD), any(),
                    eq(CLIENT_IP), any(com.fivucsas.identity.application.service.transaction.DeferredEffects.class));
            when(passwordHandler.verify(any(), eq(rUser), any())).thenAnswer(inv -> {
                calls.add("verify:" + transactionManager.openTransactions());
                return MfaStepResult.fail();
            });

            VerifyMfaStepResponse result = service.execute(req("PASSWORD", Map.of("password", "wrong")));

            assertThat(result.body()).containsEntry("status", "FAILED");
            assertThat(calls).containsExactly("reserve:1", "verify:1");
            verify(loginAccountStateGuard).recordReservedFailure(eq(rUserId), eq(AuthMethodType.PASSWORD), any(),
                    eq(CLIENT_IP), any(com.fivucsas.identity.application.service.transaction.DeferredEffects.class));
            verify(loginAccountStateGuard, never()).releaseAttempt(any(), any());
            verify(loginAccountStateGuard, never()).recordFailedAttempt(any(), any(), any(), any());
        }

        @Test
        void localFactor_nonTerminalChallenge_givesTheReservationBack() {
            MfaSession session = sessionAtStep(1, 2, "[]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN)).thenReturn(Optional.of(session));
            when(passwordHandler.verify(any(), any(), any()))
                    .thenReturn(MfaStepResult.challenge(Map.of("status", "CHALLENGE")));

            VerifyMfaStepResponse result = service.execute(req("PASSWORD", Map.of("password", "x")));

            assertThat(result.body()).containsEntry("status", "CHALLENGE");
            verify(loginAccountStateGuard).releaseAttempt(rUserId, AuthMethodType.PASSWORD);
            verify(loginAccountStateGuard, never()).recordReservedFailure(any(), any(), any(), any(), any());
        }

        @Test
        void malformedInput_isBadRequest_beforeAnyReservationOrHandlerCall() {
            MfaSession session = sessionAtStep(1, 2, "[]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN)).thenReturn(Optional.of(session));

            VerifyMfaStepResponse result = service.execute(req("PASSWORD", Map.of("password", 123)));

            assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.BAD_REQUEST);
            verify(loginAccountStateGuard, never()).reserveAttempt(any(), any(), any(), any(), any());
            verify(passwordHandler, never()).verify(any(), any(), any());
            verify(loginAccountStateGuard, never()).releaseAttempt(any(), any());
        }

        @Test
        void handlerExceptionThatJudgedNoGuess_givesTheReservationBack() {
            MfaSession session = sessionAtStep(1, 2, "[]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN)).thenReturn(Optional.of(session));
            when(passwordHandler.verify(any(), any(), any())).thenThrow(new ClassCastException("bad payload"));

            VerifyMfaStepResponse result = service.execute(req("PASSWORD", Map.of("password", "x")));

            assertThat(result.status()).isEqualTo(VerifyMfaStepResponse.Status.BAD_REQUEST);
            verify(loginAccountStateGuard).reserveAttempt(eq(rUserId), eq(AuthMethodType.PASSWORD), any(),
                    eq(CLIENT_IP), any(com.fivucsas.identity.application.service.transaction.DeferredEffects.class));
            verify(loginAccountStateGuard).releaseAttempt(rUserId, AuthMethodType.PASSWORD);
            verify(loginAccountStateGuard, never()).recordReservedFailure(any(), any(), any(), any(), any());
        }

        @Test
        void handlerTimeoutException_keepsTheReservation() {
            MfaSession session = sessionAtStep(1, 2, "[]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN)).thenReturn(Optional.of(session));
            when(passwordHandler.verify(any(), any(), any()))
                    .thenThrow(new RuntimeException(new java.net.SocketTimeoutException("timeout")));

            VerifyMfaStepResponse result = service.execute(req("PASSWORD", Map.of("password", "x")));

            assertThat(result.body()).containsEntry("status", "ERROR");
            verify(loginAccountStateGuard, never()).releaseAttempt(any(), any());
            verify(loginAccountStateGuard, never()).recordReservedFailure(any(), any(), any(), any(), any());
        }

        @Test
        void secondTransactionDomainRefusal_keepsItsOwnStatus() {
            MfaSession atGate = sessionAtStep(2, 2, "[\"PASSWORD\"]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN))
                    .thenReturn(Optional.of(atGate))
                    .thenThrow(new com.fivucsas.identity.domain.exception.AccountLockedException(60L));
            stubFaceRemote(MfaStepResult.ok());

            org.assertj.core.api.Assertions.assertThatThrownBy(
                    () -> service.execute(req("FACE", Map.of("image", "base64data"))))
                    .isInstanceOf(com.fivucsas.identity.domain.exception.AccountLockedException.class);
            verify(loginAccountStateGuard).releaseAttempt(rUserId, AuthMethodType.FACE);
            verify(loginAccountStateGuard, never()).recordSuccess(any(), any());
        }

        @Test
        void auditWriteFailureAfterAContinuedStep_doesNotTurnItIntoAnError() {
            MfaSession session = sessionAtStep(1, 2, "[]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN)).thenReturn(Optional.of(session));
            when(authFlowRepository.findById(rFlowId)).thenReturn(Optional.of(flowOf(rFlowId,
                    stepOf(1, AuthMethodType.PASSWORD), stepOf(2, AuthMethodType.FACE))));
            when(passwordHandler.verify(any(), eq(rUser), any())).thenReturn(MfaStepResult.ok());
            when(enrollmentHealthService.validateEnrollments(rUserId)).thenReturn(Map.of());
            org.mockito.Mockito.doThrow(new RuntimeException("audit table unavailable"))
                    .when(auditLogPort).logMfaStepCompleted(any(), any(), anyInt(), anyInt(), any(), any());

            VerifyMfaStepResponse result = service.execute(req("PASSWORD", Map.of("password", "right")));

            assertThat(result.body()).containsEntry("status", "STEP_COMPLETED");
                assertThat(result.body()).containsEntry("currentStep", 2);
        }

        @Test
        void auditWriteFailureAfterCompletingTheFlow_doesNotTurnItIntoAnError() {
            MfaSession session = sessionAtStep(2, 2, "[\"PASSWORD\"]");
            when(mfaSessionRepository.findBySessionTokenForUpdate(SESSION_TOKEN)).thenReturn(Optional.of(session));
            stubFaceRemote(MfaStepResult.ok());
            when(tokenGenerator.generateAccessToken(anyString(), any())).thenReturn("access-jwt");
            RefreshToken refresh = org.mockito.Mockito.mock(RefreshToken.class);
            when(refresh.getToken()).thenReturn("refresh-tok");
            when(refreshTokenService.createRefreshToken(any(), any(), any())).thenReturn(refresh);
            when(tokenGenerator.getExpirationMillis()).thenReturn(86400000L);
            org.mockito.Mockito.doThrow(new RuntimeException("audit table unavailable"))
                    .when(auditLogPort).logMfaComplete(any(), any(), any(), any());

            VerifyMfaStepResponse result = service.execute(req("FACE", Map.of("image", "base64data")));

            assertThat(result.body()).containsEntry("status", "AUTHENTICATED");
            assertThat(result.body()).containsEntry("accessToken", "access-jwt");
        }
    }
}
