package com.fivucsas.identity.application.service.handler;

import com.fivucsas.identity.application.port.output.AuditLogPort;
import com.fivucsas.identity.application.port.output.BiometricServicePort;
import com.fivucsas.identity.application.service.FaceEmbeddingLivenessPolicy;
import com.fivucsas.identity.application.service.liveness.FaceSampleCheck;
import com.fivucsas.identity.application.service.liveness.FaceVerdict;
import com.fivucsas.identity.application.service.mfa.MfaFailureNotice;
import com.fivucsas.identity.domain.model.auth.AuthMethodType;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Event;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Evidence;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Outcome;
import com.fivucsas.identity.entity.AuthFlowStep;
import com.fivucsas.identity.entity.AuthSession;
import com.fivucsas.identity.entity.Tenant;
import com.fivucsas.identity.entity.User;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

import static com.fivucsas.identity.domain.model.liveness.Decisions.decision;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class FaceAuthHandlerTest {

    @Mock private BiometricServicePort biometricServicePort;
    @Mock private AuthSession session;
    @Mock private AuthFlowStep step;

    @Mock private AuditLogPort audit;

    private static final UUID TENANT = UUID.fromString("11111111-1111-1111-1111-111111111111");

    private FaceAuthHandler handler;

    @BeforeEach
    void measuredTenant() {
        handler = handler("");
    }

    private FaceAuthHandler handler(String enforcedTenants) {
        return new FaceAuthHandler(new FaceSampleCheck(biometricServicePort,
                new FaceEmbeddingLivenessPolicy("AUDIT", enforcedTenants), audit));
    }

    /** One picture submitted in a session of {@link #TENANT}; the processor gives this answer. */
    private StepResult submit(String enforcedTenants, UUID userId, Map<String, Object> answer) {
        User user = mock(User.class);
        when(user.getId()).thenReturn(userId);
        when(session.getUser()).thenReturn(user);
        Tenant tenant = mock(Tenant.class);
        when(tenant.getId()).thenReturn(TENANT);
        when(session.getTenant()).thenReturn(tenant);
        when(biometricServicePort.verifyFace(eq(userId), any())).thenReturn(answer);
        return handler(enforcedTenants).validate(session, step, Map.of("image",
                "data:image/jpeg;base64," + Base64.getEncoder().encodeToString(new byte[]{1, 2, 3})));
    }

    @Test
    void measuredTenant_acceptsWithoutProofAndRecordsIt() {
        UUID userId = UUID.randomUUID();

        assertThat(submit("", userId, Map.of("verified", true)).isSuccess()).isTrue();

        verify(audit).logFaceLivenessDecision(decision(userId, Event.FACE_IMAGE_CHECKED,
                d -> TENANT.equals(d.tenantId()) && "AUDIT".equals(d.mode())
                        && d.evidence() == Evidence.NONE && d.outcome() == Outcome.ACCEPTED));
    }

    @Test
    void enforcedTenant_refusesAMatchWithoutProof_withAHelpfulMessage() {
        UUID userId = UUID.randomUUID();

        StepResult result = submit(TENANT.toString(), userId, Map.of("verified", true));

        assertThat(result.isSuccess()).isFalse();
        assertThat(result.error()).isEqualTo(MfaFailureNotice.FACE_LIVENESS_NOT_PROVEN.message());
        verify(audit).logFaceLivenessDecision(decision(userId, Event.FACE_IMAGE_CHECKED,
                d -> "ENFORCE".equals(d.mode()) && d.outcome() == Outcome.LIVENESS_REFUSED));
    }

    @Test
    void enforcedTenant_acceptsAMatchWithProof() {
        assertThat(submit(TENANT.toString(), UUID.randomUUID(), Map.of("verified", true,
                "liveness", Map.of("checked", true, "is_live", true))).isSuccess()).isTrue();
    }

    @Test
    void enforcedTenant_processorDown_isNeverAccepted() {
        UUID userId = UUID.randomUUID();

        StepResult result = submit(TENANT.toString(), userId,
                Map.of("success", false, "error_code", FaceVerdict.SERVICE_UNAVAILABLE));

        assertThat(result.isSuccess()).isFalse();
        assertThat(result.error()).isEqualTo(MfaFailureNotice.FACE_CHECK_INCOMPLETE.message());
        verify(audit).logFaceLivenessDecision(decision(userId, Event.FACE_IMAGE_CHECKED,
                d -> d.outcome() == Outcome.UNAVAILABLE));
    }

    @Test
    void getMethodType_ShouldReturnFace() {
        assertThat(handler.getMethodType()).isEqualTo(AuthMethodType.FACE);
    }

    @Test
    void validate_WhenVerified_ShouldReturnSuccess() {
        UUID userId = UUID.randomUUID();
        User user = mock(User.class);
        when(user.getId()).thenReturn(userId);
        when(session.getUser()).thenReturn(user);

        String fakeImage = Base64.getEncoder().encodeToString(new byte[]{1, 2, 3});
        when(biometricServicePort.verifyFace(eq(userId), any()))
                .thenReturn(Map.of("verified", true, "confidence", 0.95));

        StepResult result = handler.validate(session, step, Map.of("image", fakeImage));

        assertThat(result.isSuccess()).isTrue();
    }

    @Test
    void validate_WhenConfidenceBelowThreshold_ShouldReturnFailure() {
        UUID userId = UUID.randomUUID();
        User user = mock(User.class);
        when(user.getId()).thenReturn(userId);
        when(session.getUser()).thenReturn(user);

        String fakeImage = Base64.getEncoder().encodeToString(new byte[]{1, 2, 3});
        when(biometricServicePort.verifyFace(eq(userId), any()))
                .thenReturn(Map.of("verified", false, "confidence", 0.4));

        StepResult result = handler.validate(session, step, Map.of("image", fakeImage));

        assertThat(result.isSuccess()).isFalse();
    }

    /**
     * P0-#10 regression: previously a high `confidence` value would override
     * server-side `verified=false` via a hardcoded 0.7 cosine fallback.
     * The fix removes that fallback — handler now trusts ONLY `verified`.
     */
    @Test
    void validate_WhenVerifiedFalseButConfidenceHigh_ShouldReturnFailure() {
        UUID userId = UUID.randomUUID();
        User user = mock(User.class);
        when(user.getId()).thenReturn(userId);
        when(session.getUser()).thenReturn(user);

        String fakeImage = Base64.getEncoder().encodeToString(new byte[]{1, 2, 3});
        when(biometricServicePort.verifyFace(eq(userId), any()))
                .thenReturn(Map.of("verified", false, "confidence", 0.95));

        StepResult result = handler.validate(session, step, Map.of("image", fakeImage));

        assertThat(result.isSuccess())
                .as("server verified=false must NOT be overridden by high confidence")
                .isFalse();
    }

    /**
     * P0-#10: even when confidence is low, if the server (which applies the
     * adaptive aging threshold) reports verified=true, we trust it.
     */
    @Test
    void validate_WhenVerifiedTrueButConfidenceLow_ShouldReturnSuccess() {
        UUID userId = UUID.randomUUID();
        User user = mock(User.class);
        when(user.getId()).thenReturn(userId);
        when(session.getUser()).thenReturn(user);

        String fakeImage = Base64.getEncoder().encodeToString(new byte[]{1, 2, 3});
        when(biometricServicePort.verifyFace(eq(userId), any()))
                .thenReturn(Map.of("verified", true, "confidence", 0.5));

        StepResult result = handler.validate(session, step, Map.of("image", fakeImage));

        assertThat(result.isSuccess())
                .as("server verified=true must be trusted (server-side adaptive threshold)")
                .isTrue();
    }

    /**
     * P0-#10: missing `verified` field is treated as hard-reject (fail-closed)
     * and logged at ERROR level. Previously the handler would silently fall
     * through to the 0.7 confidence fallback.
     */
    @Test
    void validate_WhenVerifiedFieldMissing_ShouldReturnFailure() {
        UUID userId = UUID.randomUUID();
        User user = mock(User.class);
        when(user.getId()).thenReturn(userId);
        when(session.getUser()).thenReturn(user);

        String fakeImage = Base64.getEncoder().encodeToString(new byte[]{1, 2, 3});
        Map<String, Object> noVerifiedField = new HashMap<>();
        noVerifiedField.put("confidence", 0.99);
        when(biometricServicePort.verifyFace(eq(userId), any()))
                .thenReturn(noVerifiedField);

        StepResult result = handler.validate(session, step, Map.of("image", fakeImage));

        assertThat(result.isSuccess())
                .as("missing `verified` field must fail closed, not fall back to confidence")
                .isFalse();
    }

    @Test
    void validate_WhenNoImage_ShouldReturnFailure() {
        StepResult result = handler.validate(session, step, Map.of());

        assertThat(result.isSuccess()).isFalse();
        assertThat(result.error()).isEqualTo("Face image is required");
    }

    @Test
    void validate_WhenNoUser_ShouldReturnFailure() {
        String fakeImage = Base64.getEncoder().encodeToString(new byte[]{1, 2, 3});
        when(session.getUser()).thenReturn(null);

        StepResult result = handler.validate(session, step, Map.of("image", fakeImage));

        assertThat(result.isSuccess()).isFalse();
        assertThat(result.error()).contains("User must be identified");
    }

    @Test
    void validate_WhenServiceError_ShouldReturnFailure() {
        UUID userId = UUID.randomUUID();
        User user = mock(User.class);
        when(user.getId()).thenReturn(userId);
        when(session.getUser()).thenReturn(user);

        String fakeImage = Base64.getEncoder().encodeToString(new byte[]{1, 2, 3});
        when(biometricServicePort.verifyFace(eq(userId), any()))
                .thenThrow(new RuntimeException("Service down"));

        StepResult result = handler.validate(session, step, Map.of("image", fakeImage));

        assertThat(result.isSuccess()).isFalse();
        assertThat(result.error()).contains("unavailable");
    }

    @Test
    void requiresEnrollment_ShouldReturnTrue() {
        assertThat(handler.requiresEnrollment()).isTrue();
    }
}
