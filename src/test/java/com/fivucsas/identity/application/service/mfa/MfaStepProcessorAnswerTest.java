package com.fivucsas.identity.application.service.mfa;

import com.fivucsas.identity.application.port.input.ManageDeviceUseCase;
import com.fivucsas.identity.application.port.output.AuditLogPort;
import com.fivucsas.identity.application.port.output.AuthFlowRepositoryPort;
import com.fivucsas.identity.application.port.output.PuzzleSessionGuardPort;
import com.fivucsas.identity.application.port.output.TokenGenerationPort;
import com.fivucsas.identity.application.service.ClientSideEmbeddingPolicy;
import com.fivucsas.identity.application.service.ClientSideVoiceEmbeddingPolicy;
import com.fivucsas.identity.application.service.EnrollmentHealthService;
import com.fivucsas.identity.application.service.FaceEmbeddingLivenessPolicy;
import com.fivucsas.identity.application.service.LoginAccountStateGuard;
import com.fivucsas.identity.application.service.TenantAuthMethodPolicy;
import com.fivucsas.identity.application.service.mfa.handler.FaceVerifyMfaStepHandler;
import com.fivucsas.identity.application.service.mfa.handler.PuzzleVerifyMfaStepHandler;
import com.fivucsas.identity.application.service.mfa.handler.VoiceVerifyMfaStepHandler;
import com.fivucsas.identity.application.service.transaction.TrackingTransactionManager;
import com.fivucsas.identity.application.service.transaction.TransactionRunner;
import com.fivucsas.identity.domain.exception.AccountLockedException;
import com.fivucsas.identity.domain.model.auth.AuthMethodType;
import com.fivucsas.identity.domain.repository.UserRepository;
import com.fivucsas.identity.entity.AuthFlow;
import com.fivucsas.identity.entity.AuthFlowStep;
import com.fivucsas.identity.entity.AuthMethod;
import com.fivucsas.identity.entity.MfaSession;
import com.fivucsas.identity.entity.User;
import com.fivucsas.identity.infrastructure.adapter.BiometricServiceAdapter;
import com.fivucsas.identity.repository.MfaSessionRepository;
import com.fivucsas.identity.service.RefreshTokenService;
import com.fivucsas.identity.testsupport.ProcessorStub;
import com.fivucsas.identity.testsupport.StrikeTable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.web.client.RestClient;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * What an answer of the biometric-processor costs the user, through the real service, the
 * real handlers and the real adapter: every judged failure is a strike, an outage is none.
 */
@DisplayName("MFA step: which processor answers cost a login attempt")
class MfaStepProcessorAnswerTest {

    private static final int MAX_STRIKES = 5;
    private static final String TOKEN = "mfa-session-token";
    private static final String LIVENESS_FAILED = "{\"detail\":{\"error_code\":\"LIVENESS_FAILED\","
            + "\"message\":\"Liveness check failed\",\"score\":3.1}}";
    private static final String ANTISPOOF_BLOCKED = "{\"detail\":{\"error_code\":\"ANTISPOOF_BLOCKED\","
            + "\"reason\":\"HYBRID_FUSION_SPOOF\"}}";

    private final UUID userId = UUID.randomUUID();
    private final StrikeTable strikes = new StrikeTable();
    private final AuditLogPort audit = mock(AuditLogPort.class);
    private final MfaSessionRepository sessions = mock(MfaSessionRepository.class);
    private final AuthFlowRepositoryPort flows = mock(AuthFlowRepositoryPort.class);
    private final UserRepository users = mock(UserRepository.class);
    private ProcessorStub processor;

    @BeforeEach
    void start() throws IOException {
        processor = new ProcessorStub();
    }

    @AfterEach
    void stop() {
        processor.close();
    }

    @ParameterizedTest(name = "HTTP {0}")
    @DisplayName("a photo in front of the camera costs a strike, locks at the limit and is audited as a spoof")
    @ValueSource(ints = {400, 403})
    void spoofedFace_costsAStrike(int status) {
        processor.answer(status, status == 400 ? LIVENESS_FAILED : ANTISPOOF_BLOCKED);
        VerifyMfaStepService service = service(AuthMethodType.FACE);

        for (int i = 0; i < MAX_STRIKES; i++) {
            assertThat(step(service, AuthMethodType.FACE)).containsEntry("status", "FAILED");
        }

        assertThat(strikes.strikes(userId, "FACE")).isEqualTo(MAX_STRIKES);
        assertThatThrownBy(() -> step(service, AuthMethodType.FACE)).isInstanceOf(AccountLockedException.class);
        assertThat(processor.requests()).as("the locked factor is not judged again").hasSize(MAX_STRIKES);
        verify(audit, times(MAX_STRIKES)).logMfaStepFailed(eq(userId.toString()), eq("FACE"),
                eq(MfaFailureReasons.FACE_SPOOF_DETECTED), any(), any());
    }

    @ParameterizedTest(name = "{0}, HTTP {1}")
    @DisplayName("an outage costs nothing and asks the user to try again later")
    @CsvSource({"FACE,503", "FACE,500", "FACE,429", "VOICE,503", "VOICE,500", "PUZZLE,503", "PUZZLE,502"})
    void outage_costsNothing(AuthMethodType method, int status) {
        processor.answer(status, "");
        VerifyMfaStepService service = service(method);

        // More tries than strikes and than the breaker's minimum: refused calls cost nothing either.
        for (int i = 0; i < 4 * MAX_STRIKES; i++) {
            assertThat(step(service, method))
                    .containsEntry("status", "ERROR")
                    .containsEntry("error", "VERIFIER_UNAVAILABLE")
                    .containsEntry("retryable", true);
        }

        assertThat(strikes.strikes(userId, method.name())).isZero();
        assertThat(strikes.isLocked(userId, method.name())).isFalse();
        verify(audit, never()).logMfaStepFailed(any(), any(), eq(MfaFailureReasons.FACE_VERIFICATION_FAILED),
                any(), any());
        verify(audit, times(4 * MAX_STRIKES)).logMfaStepFailed(eq(userId.toString()), eq(method.name()),
                eq(MfaFailureReasons.VERIFIER_UNAVAILABLE), any(), any());
    }

    @ParameterizedTest
    @DisplayName("a processor nobody can reach costs nothing")
    @CsvSource({"FACE", "VOICE", "PUZZLE"})
    void unreachableProcessor_costsNothing(AuthMethodType method) {
        VerifyMfaStepService service = service(method);
        processor.close();

        assertThat(step(service, method)).containsEntry("error", "VERIFIER_UNAVAILABLE");

        assertThat(strikes.strikes(userId, method.name())).isZero();
    }

    @ParameterizedTest
    @DisplayName("a comparison that did not match, or an answer without a verdict, costs a strike")
    @CsvSource(delimiter = '|', quoteCharacter = '~', value = {
            "FACE|200|{\"verified\":false}", "VOICE|200|{\"verified\":false}", "PUZZLE|200|{\"verified\":false}",
            "FACE|200|{}", "FACE|404|{\"error_code\":\"EMBEDDING_NOT_FOUND\"}",
            "VOICE|400|{\"detail\":\"bad audio\"}", "PUZZLE|404|{\"detail\":\"unknown session\"}"})
    void judgedFailure_costsAStrike(AuthMethodType method, int status, String body) {
        processor.answer(status, body);

        assertThat(step(service(method), method)).containsEntry("status", "FAILED");

        assertThat(strikes.strikes(userId, method.name())).isEqualTo(1);
    }

    @ParameterizedTest
    @DisplayName("a made-up voice vector with overflowing values is refused before it is sent")
    @ValueSource(doubles = {1e39, -1e39, 1001, Double.POSITIVE_INFINITY, Double.NaN})
    void overflowingVoiceVector_isRefused(double value) {
        VerifyMfaStepService service = service(AuthMethodType.VOICE);

        VerifyMfaStepResponse response = service.execute(request(AuthMethodType.VOICE,
                Map.of("embedding", Collections.nCopies(256, value))));

        assertThat(response.status()).isNotEqualTo(VerifyMfaStepResponse.Status.OK);
        assertThat(processor.requests()).isEmpty();
        assertThat(strikes.strikes(userId, "VOICE")).isZero();
    }

    @Test
    @DisplayName("a request for a picture that could not be delivered is not audited as a valid code")
    void undeliveredChallenge_isNotAuditedAsAValidCode() {
        VerifyMfaStepService service = service(AuthMethodType.FACE);
        MfaSession session = sessions.findBySessionTokenForUpdate(TOKEN).orElseThrow();
        when(sessions.findBySessionTokenForUpdate(TOKEN)).thenReturn(Optional.of(session))
                .thenThrow(new IllegalStateException("database unavailable"));

        // Liveness ENFORCE answers a bare embedding with "send a picture": nothing was judged.
        service.execute(request(AuthMethodType.FACE, Map.of("embedding", Collections.nCopies(512, 0.1))));

        List<String> reasons = new ArrayList<>();
        org.mockito.Mockito.mockingDetails(audit).getInvocations().stream()
                .filter(call -> call.getMethod().getName().equals("logMfaStepFailed"))
                .forEach(call -> reasons.add(call.getArgument(2)));
        assertThat(reasons).contains("challenge_not_delivered_apply_failed")
                .noneMatch(reason -> reason.startsWith("valid_code_not_applied"));
        assertThat(strikes.strikes(userId, "FACE")).isZero();
    }

    private Map<String, Object> step(VerifyMfaStepService service, AuthMethodType method) {
        return service.execute(request(method, switch (method) {
            case FACE -> Map.of("image", "data:image/jpeg;base64,/9j/4AAQ");
            case VOICE -> Map.of("voiceData", "UklGRg==");
            default -> Map.of("puzzle_session_id", "puzzle-session");
        })).body();
    }

    private static VerifyMfaStepRequest request(AuthMethodType method, Map<String, Object> data) {
        return new VerifyMfaStepRequest(TOKEN, method.name(), data, "10.0.0.1", "test-agent");
    }

    /** A login of one user at step 2 of 3, where step 2 asks for the given method. */
    private VerifyMfaStepService service(AuthMethodType method) {
        UUID flowId = UUID.randomUUID();
        MfaSession session = MfaSession.builder().id(UUID.randomUUID()).sessionToken(TOKEN).userId(userId)
                .tenantId(UUID.randomUUID()).flowId(flowId).currentStep(2).totalSteps(3)
                .stepsData("[\"PASSWORD\"]").expiresAt(Instant.now().plusSeconds(300)).build();
        User user = mock(User.class);
        lenient().when(user.getId()).thenReturn(userId);
        lenient().when(user.getEmail()).thenReturn("user@example.com");
        lenient().when(user.isActive()).thenReturn(true);
        AuthFlow flow = mock(AuthFlow.class);
        List<AuthFlowStep> steps = List.of(flowStep(2, method), flowStep(3, method));
        when(flow.getSteps()).thenReturn(steps);
        when(sessions.findBySessionTokenForUpdate(TOKEN)).thenReturn(Optional.of(session));
        when(users.findById(userId)).thenReturn(Optional.of(user));
        when(flows.findById(flowId)).thenReturn(Optional.of(flow));
        TenantAuthMethodPolicy tenantPolicy = mock(TenantAuthMethodPolicy.class);
        when(tenantPolicy.isLoginMethodAllowedForTenant(any(), any())).thenReturn(true);
        PuzzleSessionGuardPort puzzleGuard = mock(PuzzleSessionGuardPort.class);
        lenient().when(puzzleGuard.traceContractFor(any()))
                .thenReturn(Optional.of(PuzzleSessionGuardPort.CONTRACT_V1));

        TransactionRunner runner = new TransactionRunner(new TrackingTransactionManager());
        BiometricServiceAdapter adapter =
                new BiometricServiceAdapter(RestClient.builder(), processor.baseUrl(), "", 1000, 8000);
        ClientSideEmbeddingPolicy embeddings = new ClientSideEmbeddingPolicy(true, "");
        return new VerifyMfaStepService(List.of(
                        new FaceVerifyMfaStepHandler(adapter, embeddings,
                                new FaceEmbeddingLivenessPolicy("ENFORCE", ""), audit),
                        new VoiceVerifyMfaStepHandler(adapter, new ClientSideVoiceEmbeddingPolicy(true, "")),
                        new PuzzleVerifyMfaStepHandler(adapter, flows, embeddings, puzzleGuard, runner)),
                sessions, users, flows, mock(EnrollmentHealthService.class), mock(TokenGenerationPort.class),
                mock(RefreshTokenService.class), audit, new AvailableMethodsResolver(), tenantPolicy,
                new LoginAccountStateGuard(mock(com.fivucsas.identity.repository.UserRepository.class),
                        strikes.repository(), audit, runner),
                mock(ManageDeviceUseCase.class), runner);
    }

    private static AuthFlowStep flowStep(int order, AuthMethodType type) {
        AuthMethod method = mock(AuthMethod.class);
        lenient().when(method.getType()).thenReturn(type);
        AuthFlowStep step = mock(AuthFlowStep.class);
        lenient().when(step.getStepOrder()).thenReturn(order);
        lenient().when(step.getAvailableMethods()).thenReturn(List.of(method));
        return step;
    }
}
