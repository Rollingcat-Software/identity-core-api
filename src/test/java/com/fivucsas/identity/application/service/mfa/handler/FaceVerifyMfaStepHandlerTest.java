package com.fivucsas.identity.application.service.mfa.handler;

import com.fivucsas.identity.application.port.output.AuditLogPort;
import com.fivucsas.identity.application.port.output.BiometricServicePort;
import com.fivucsas.identity.application.service.ClientSideEmbeddingPolicy;
import com.fivucsas.identity.application.service.FaceEmbeddingLivenessPolicy;
import com.fivucsas.identity.application.service.liveness.FaceSampleCheck;
import com.fivucsas.identity.application.service.mfa.LivenessEmbeddingDigest;
import com.fivucsas.identity.application.service.mfa.MfaFailureReasons;
import com.fivucsas.identity.application.service.mfa.MfaStepResult;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Event;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Evidence;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Flow;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Outcome;
import com.fivucsas.identity.entity.MfaSession;
import com.fivucsas.identity.entity.User;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;

import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

import static com.fivucsas.identity.domain.model.liveness.Decisions.decision;
import static com.fivucsas.identity.domain.model.liveness.Decisions.ofEvent;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Routing tests for {@link FaceVerifyMfaStepHandler} across both
 * {@link ClientSideEmbeddingPolicy} states (Phase 5, sub-project A), plus the
 * gap Ü2 liveness rule ({@link FaceEmbeddingLivenessPolicy}).
 *
 * <ul>
 *   <li>policy OFF → always the legacy image path ({@code verifyFace}), even if
 *       an embedding is present (byte-identical legacy behaviour);</li>
 *   <li>policy ON + embedding present → the embedding path
 *       ({@code verifyEmbedding}), subject to the Ü2 rule when no PUZZLE was
 *       completed earlier;</li>
 *   <li>policy ON but image (no embedding) → still the legacy image path.</li>
 * </ul>
 * The {@code verified}/spoof handling is shared by both paths.
 */
@DisplayName("FaceVerifyMfaStepHandler — image vs embedding routing")
class FaceVerifyMfaStepHandlerTest {

    private static final UUID USER_ID = UUID.fromString("11111111-2222-3333-4444-555555555555");
    private static final UUID TENANT_ID = UUID.fromString("99999999-8888-7777-6666-555555555555");
    private static final String IMAGE_B64 = Base64.getEncoder().encodeToString("fake-jpeg".getBytes());
    private static final List<Double> EMBEDDING = List.of(0.1, 0.2, 0.3);

    private BiometricServicePort bio;
    private AuditLogPort audit;
    private MfaSession session;
    private User user;

    @BeforeEach
    void setUp() {
        bio = mock(BiometricServicePort.class);
        audit = mock(AuditLogPort.class);
        session = mock(MfaSession.class);
        user = mock(User.class);
        when(user.getId()).thenReturn(USER_ID);
        when(session.getTenantId()).thenReturn(TENANT_ID);
    }

    private FaceVerifyMfaStepHandler handlerWithPolicy(boolean enabled) {
        // Default liveness mode (AUDIT): the routing contract below must be
        // unchanged by the Ü2 rule.
        return handler(enabled, "AUDIT");
    }

    private FaceVerifyMfaStepHandler handler(boolean embeddingEnabled, String livenessMode) {
        ClientSideEmbeddingPolicy policy =
                new ClientSideEmbeddingPolicy(embeddingEnabled, "");
        return new FaceVerifyMfaStepHandler(policy,
                new FaceSampleCheck(bio, new FaceEmbeddingLivenessPolicy(livenessMode, ""), audit));
    }

    static Stream<Map<String, Object>> answersWithoutLivenessStatement() {
        return Stream.of(
                Map.of("verified", true),
                Map.of("verified", true, "liveness", "yes"),
                Map.of("verified", true, "liveness", Map.of("checked", false, "is_live", true)),
                Map.of("verified", true, "liveness", Map.of("checked", true, "is_live", false)),
                Map.of("verified", true, "liveness", Map.of("checked", true)));
    }

    @Test
    @DisplayName("policy OFF + embedding present → legacy verifyFace (image), embedding ignored")
    void policyOff_embeddingPresent_usesImagePath() {
        when(bio.verifyFace(eq(USER_ID), any())).thenReturn(Map.of("verified", true));
        FaceVerifyMfaStepHandler handler = handlerWithPolicy(false);

        Map<String, Object> data = Map.of("image", IMAGE_B64, "embedding", EMBEDDING);
        MfaStepResult result = handler.verify(session, user, data);

        assertThat(result.valid()).isTrue();
        verify(bio, times(1)).verifyFace(eq(USER_ID), any());
        verify(bio, never()).verifyEmbedding(any(), any(), any());
    }

    @Test
    @DisplayName("policy ON + embedding present → verifyEmbedding (embedding path)")
    void policyOn_embeddingPresent_usesEmbeddingPath() {
        when(bio.verifyEmbedding(eq(TENANT_ID.toString()), eq(USER_ID), eq(EMBEDDING)))
                .thenReturn(Map.of("verified", true));
        FaceVerifyMfaStepHandler handler = handlerWithPolicy(true);

        // No "image" key at all — the browser computed the embedding on-device.
        Map<String, Object> data = Map.of("embedding", EMBEDDING);
        MfaStepResult result = handler.verify(session, user, data);

        assertThat(result.valid()).isTrue();
        verify(bio, times(1)).verifyEmbedding(eq(TENANT_ID.toString()), eq(USER_ID), eq(EMBEDDING));
        verify(bio, never()).verifyFace(any(), any());
    }

    @Test
    @DisplayName("policy ON but image only (no embedding) → legacy verifyFace")
    void policyOn_imageOnly_usesImagePath() {
        when(bio.verifyFace(eq(USER_ID), any())).thenReturn(Map.of("verified", true));
        FaceVerifyMfaStepHandler handler = handlerWithPolicy(true);

        Map<String, Object> data = Map.of("image", IMAGE_B64);
        MfaStepResult result = handler.verify(session, user, data);

        assertThat(result.valid()).isTrue();
        verify(bio, times(1)).verifyFace(eq(USER_ID), any());
        verify(bio, never()).verifyEmbedding(any(), any(), any());
    }

    @Test
    @DisplayName("embedding path: server verified=false → fail")
    void policyOn_embeddingPath_serverRejects_fails() {
        when(bio.verifyEmbedding(any(), eq(USER_ID), any()))
                .thenReturn(Map.of("verified", false));
        FaceVerifyMfaStepHandler handler = handlerWithPolicy(true);

        MfaStepResult result = handler.verify(session, user, Map.of("embedding", EMBEDDING));

        assertThat(result.valid()).isFalse();
    }

    @Test
    void verify_WhenEmbeddingPathServerRejects_ShouldReportFaceMismatchReason() {
        when(bio.verifyEmbedding(any(), eq(USER_ID), any()))
                .thenReturn(Map.of("verified", false));
        FaceVerifyMfaStepHandler handler = handlerWithPolicy(true);

        MfaStepResult result = handler.verify(session, user, Map.of("embedding", EMBEDDING));

        assertThat(result.failureReason()).isEqualTo(MfaFailureReasons.FACE_MISMATCH);
    }

    @Test
    void verify_WhenImagePathServerRejects_ShouldReportFaceMismatchReason() {
        when(bio.verifyFace(eq(USER_ID), any())).thenReturn(Map.of("verified", false));
        FaceVerifyMfaStepHandler handler = handlerWithPolicy(false);

        MfaStepResult result = handler.verify(session, user, Map.of("image", IMAGE_B64));

        assertThat(result.failureReason()).isEqualTo(MfaFailureReasons.FACE_MISMATCH);
    }

    @Test
    void verify_WhenSpoofDetected_ShouldReportSpoofReason() {
        when(bio.verifyEmbedding(any(), eq(USER_ID), any()))
                .thenReturn(Map.of("error_code", "SPOOF_DETECTED"));
        FaceVerifyMfaStepHandler handler = handlerWithPolicy(true);

        MfaStepResult result = handler.verify(session, user, Map.of("embedding", EMBEDDING));

        assertThat(result.failureReason()).isEqualTo(MfaFailureReasons.FACE_SPOOF_DETECTED);
    }

    @Test
    void verify_WhenVerifierReturnsNoVerdict_ShouldReportNoVerdictReason() {
        when(bio.verifyEmbedding(any(), eq(USER_ID), any()))
                .thenReturn(Map.of("distance", 0.3));
        FaceVerifyMfaStepHandler handler = handlerWithPolicy(true);

        MfaStepResult result = handler.verify(session, user, Map.of("embedding", EMBEDDING));

        assertThat(result.failureReason()).isEqualTo(MfaFailureReasons.FACE_VERIFIER_NO_VERDICT);
    }

    @Test
    void verify_WhenNoImageAndNoEmbedding_ShouldReportMissingFaceImage() {
        FaceVerifyMfaStepHandler handler = handlerWithPolicy(true);

        MfaStepResult result = handler.verify(session, user, Map.of());

        assertThat(result.failureReason()).isEqualTo(MfaFailureReasons.MISSING_FACE_IMAGE);
    }

    @Test
    @DisplayName("embedding path: SPOOF_DETECTED error_code → hard fail")
    void policyOn_embeddingPath_spoof_fails() {
        when(bio.verifyEmbedding(any(), eq(USER_ID), any()))
                .thenReturn(Map.of("error_code", "SPOOF_DETECTED"));
        FaceVerifyMfaStepHandler handler = handlerWithPolicy(true);

        MfaStepResult result = handler.verify(session, user, Map.of("embedding", EMBEDDING));

        assertThat(result.valid()).isFalse();
    }

    @Test
    @DisplayName("embedding path: missing `verified` field → hard reject (fail-closed)")
    void policyOn_embeddingPath_missingVerified_failsClosed() {
        when(bio.verifyEmbedding(any(), eq(USER_ID), any()))
                .thenReturn(Map.of("distance", 0.3));
        FaceVerifyMfaStepHandler handler = handlerWithPolicy(true);

        MfaStepResult result = handler.verify(session, user, Map.of("embedding", EMBEDDING));

        assertThat(result.valid()).isFalse();
    }

    @Test
    @DisplayName("policy ON + neither image nor embedding → fail, no bio call")
    void policyOn_noPayload_fails() {
        FaceVerifyMfaStepHandler handler = handlerWithPolicy(true);

        MfaStepResult result = handler.verify(session, user, Map.of());

        assertThat(result.valid()).isFalse();
        verifyNoInteractions(bio);
    }

    @Test
    @DisplayName("policy ON + empty embedding list + no image → fail, no bio call")
    void policyOn_emptyEmbedding_fails() {
        FaceVerifyMfaStepHandler handler = handlerWithPolicy(true);

        MfaStepResult result = handler.verify(session, user, Map.of("embedding", List.of()));

        assertThat(result.valid()).isFalse();
        verifyNoInteractions(bio);
    }

    // ─────────────────────────────────────────────────────────────────
    // Gap Ü2: liveness rule for the embedding path
    // (FaceEmbeddingLivenessPolicy: OFF | AUDIT | ENFORCE × paired × image)
    // ─────────────────────────────────────────────────────────────────

    @Nested
    @DisplayName("Ü2 liveness rule")
    class LivenessRule {

        @BeforeEach
        void stubSession() {
            when(session.getCurrentStep()).thenReturn(2);
            when(session.getTotalSteps()).thenReturn(2);
            when(session.getUserAgent()).thenReturn("ua/1.0");
            when(session.getIpAddress()).thenReturn("10.0.0.9");
        }

        private void unpaired() {
            when(session.getCompletedMethods()).thenReturn(List.of("PASSWORD"));
        }

        /** A bound PUZZLE earlier in the session matched EXACTLY {@code EMBEDDING}. */
        private void paired() {
            when(session.getCompletedMethods()).thenReturn(List.of("PASSWORD", "PUZZLE"));
            when(session.getLivenessEmbeddingSha256()).thenReturn(LivenessEmbeddingDigest.sha256Hex(EMBEDDING));
        }

        /** A PUZZLE completed earlier, but without identity binding: nothing pinned. */
        private void puzzleNotBound() {
            when(session.getCompletedMethods()).thenReturn(List.of("PASSWORD", "PUZZLE"));
            when(session.getLivenessEmbeddingSha256()).thenReturn(null);
        }

        /** A bound PUZZLE pinned a DIFFERENT embedding (e.g. the attacker's own live face). */
        private void puzzleBoundToOtherEmbedding() {
            when(session.getCompletedMethods()).thenReturn(List.of("PASSWORD", "PUZZLE"));
            when(session.getLivenessEmbeddingSha256())
                    .thenReturn(LivenessEmbeddingDigest.sha256Hex(List.of(0.9, 0.8, 0.7)));
        }

        private void embeddingMatches() {
            when(bio.verifyEmbedding(eq(TENANT_ID.toString()), eq(USER_ID), eq(EMBEDDING)))
                    .thenReturn(Map.of("verified", true));
        }

        private void imageMatches() {
            when(bio.verifyFace(eq(USER_ID), any())).thenReturn(Map.of("verified", true,
                    "liveness", Map.of("checked", true, "is_live", true, "backend", "uniface")));
        }

        private FaceLivenessDecision recorded() {
            ArgumentCaptor<FaceLivenessDecision> row = ArgumentCaptor.forClass(FaceLivenessDecision.class);
            verify(audit, times(1)).logFaceLivenessDecision(row.capture());
            return row.getValue();
        }

        // ---- the outcome is recorded, once, whatever it is ----

        @Test
        @DisplayName("AUDIT: a stranger without a proof is recorded as NOT_MATCHED, not as a person who would be stopped")
        void audit_unpaired_notMatched() {
            unpaired();
            when(bio.verifyEmbedding(any(), any(), any())).thenReturn(Map.of("verified", false));

            MfaStepResult r = handler(true, "AUDIT").verify(session, user, Map.of("embedding", EMBEDDING));

            assertThat(r.valid()).isFalse();
            assertThat(recorded().outcome()).isEqualTo(Outcome.NOT_MATCHED);
        }

        @ParameterizedTest
        @ValueSource(strings = {"AUDIT", "ENFORCE"})
        @DisplayName("processor down on the image path: refused, recorded as UNAVAILABLE")
        void processorDown_image_neverAccepted(String mode) {
            when(bio.verifyFace(any(), any())).thenReturn(
                    Map.of("success", false, "error_code", "SERVICE_UNAVAILABLE", "message", "x"));

            MfaStepResult r = handler(true, mode).verify(session, user, Map.of("image", IMAGE_B64));

            assertThat(r.valid()).isFalse();
            assertThat(r.failureReason()).isEqualTo(MfaFailureReasons.FACE_VERIFIER_NO_VERDICT);
            assertThat(recorded().outcome()).isEqualTo(Outcome.UNAVAILABLE);
        }

        @Test
        @DisplayName("ENFORCE + processor throws on a re-routed picture: no acceptance, recorded as UNAVAILABLE")
        void processorThrows_enforced_neverAccepted() {
            unpaired();
            when(bio.verifyFace(any(), any())).thenThrow(new IllegalStateException("boom"));

            assertThatThrownBy(() -> handler(true, "ENFORCE").verify(session, user,
                    Map.of("embedding", EMBEDDING, "image", IMAGE_B64)))
                    .isInstanceOf(IllegalStateException.class);
            assertThat(recorded().outcome()).isEqualTo(Outcome.UNAVAILABLE);
        }

        @ParameterizedTest
        @MethodSource("com.fivucsas.identity.application.service.mfa.handler.FaceVerifyMfaStepHandlerTest#answersWithoutLivenessStatement")
        @DisplayName("ENFORCE: a matching picture without the processor's liveness statement is refused")
        void enforced_matchWithoutStatement_refused(Map<String, Object> answer) {
            when(bio.verifyFace(any(), any())).thenReturn(answer);

            MfaStepResult r = handler(true, "ENFORCE").verify(session, user, Map.of("image", IMAGE_B64));

            assertThat(r.valid()).isFalse();
            assertThat(r.failureReason()).isEqualTo(MfaFailureReasons.FACE_LIVENESS_NOT_PROVEN);
            FaceLivenessDecision row = recorded();
            assertThat(row.outcome()).isEqualTo(Outcome.LIVENESS_REFUSED);
            assertThat(row.evidence()).isEqualTo(Evidence.NONE);
        }

        @Test
        @DisplayName("AUDIT: the same answer still signs in, recorded without a proof")
        void audited_matchWithoutStatement_acceptedWithoutProof() {
            when(bio.verifyFace(any(), any())).thenReturn(Map.of("verified", true));

            MfaStepResult r = handler(true, "AUDIT").verify(session, user, Map.of("image", IMAGE_B64));

            assertThat(r.valid()).isTrue();
            assertThat(recorded().evidence()).isEqualTo(Evidence.NONE);
        }

        @Test
        @DisplayName("mixed tenants: the same submission is measured for one tenant and stopped for the enforced one")
        void mixedTenants() {
            unpaired();
            UUID enforced = UUID.fromString("22222222-2222-2222-2222-222222222222");
            FaceVerifyMfaStepHandler h = new FaceVerifyMfaStepHandler(
                    new ClientSideEmbeddingPolicy(true, ""),
                    new FaceSampleCheck(bio, new FaceEmbeddingLivenessPolicy("AUDIT", enforced.toString()), audit));
            embeddingMatches();

            assertThat(h.verify(session, user, Map.of("embedding", EMBEDDING)).valid()).isTrue();
            when(session.getTenantId()).thenReturn(enforced);
            assertThat(h.verify(session, user, Map.of("embedding", EMBEDDING)).isChallenge()).isTrue();

            verify(bio, times(1)).verifyEmbedding(any(), any(), any());
            verify(audit).logFaceLivenessDecision(decision(USER_ID, Event.FACE_EMBEDDING_UNPAIRED,
                    d -> TENANT_ID.equals(d.tenantId()) && "AUDIT".equals(d.mode())));
            verify(audit).logFaceLivenessDecision(decision(USER_ID, Event.FACE_IMAGE_REQUIRED,
                    d -> enforced.equals(d.tenantId()) && "ENFORCE".equals(d.mode())
                            && d.outcome() == Outcome.IMAGE_REQUESTED));
        }

        // ---- OFF ----

        @Test
        @DisplayName("OFF + unpaired + no image → embedding path, no audit")
        void off_unpaired_noImage() {
            unpaired();
            embeddingMatches();

            MfaStepResult r = handler(true, "OFF").verify(session, user, Map.of("embedding", EMBEDDING));

            assertThat(r.valid()).isTrue();
            assertThat(r.isChallenge()).isFalse();
            verify(bio, never()).verifyFace(any(), any());
            verifyNoInteractions(audit);
        }

        @Test
        @DisplayName("OFF + unpaired + image present → embedding still wins (old behaviour), no audit")
        void off_unpaired_image() {
            unpaired();
            embeddingMatches();

            MfaStepResult r = handler(true, "OFF").verify(session, user,
                    Map.of("embedding", EMBEDDING, "image", IMAGE_B64));

            assertThat(r.valid()).isTrue();
            verify(bio, never()).verifyFace(any(), any());
            verifyNoInteractions(audit);
        }

        @Test
        @DisplayName("OFF + paired → embedding path, no audit")
        void off_paired() {
            paired();
            embeddingMatches();

            MfaStepResult r = handler(true, "OFF").verify(session, user, Map.of("embedding", EMBEDDING));

            assertThat(r.valid()).isTrue();
            verifyNoInteractions(audit);
        }

        // ---- AUDIT ----

        @Test
        @DisplayName("AUDIT + unpaired + no image → embedding path + FACE_EMBEDDING_UNPAIRED audit (no embedding in it)")
        void audit_unpaired_noImage() {
            unpaired();
            embeddingMatches();

            MfaStepResult r = handler(true, "AUDIT").verify(session, user, Map.of("embedding", EMBEDDING));

            assertThat(r.valid()).isTrue();
            assertThat(r.isChallenge()).isFalse();
            verify(bio, never()).verifyFace(any(), any());
            FaceLivenessDecision row = recorded();
            assertThat(row).isEqualTo(new FaceLivenessDecision(TENANT_ID, USER_ID, Event.FACE_EMBEDDING_UNPAIRED,
                    Flow.SIGN_IN, "AUDIT", Evidence.NONE, Outcome.ACCEPTED, "NO_PUZZLE", "2/2",
                    "10.0.0.9", "ua/1.0"));
            assertThat(row.metadata().toString()).doesNotContain("0.1", "0.2", "0.3");
        }

        @Test
        @DisplayName("AUDIT + unpaired + image present → embedding still wins (unchanged) + audit")
        void audit_unpaired_image() {
            unpaired();
            embeddingMatches();

            MfaStepResult r = handler(true, "AUDIT").verify(session, user,
                    Map.of("embedding", EMBEDDING, "image", IMAGE_B64));

            assertThat(r.valid()).isTrue();
            verify(bio, never()).verifyFace(any(), any());
            verify(audit).logFaceLivenessDecision(decision(USER_ID, Event.FACE_EMBEDDING_UNPAIRED));
        }

        @Test
        @DisplayName("AUDIT + paired → embedding path + FACE_EMBEDDING_PAIRED audit")
        void audit_paired() {
            paired();
            embeddingMatches();

            MfaStepResult r = handler(true, "AUDIT").verify(session, user, Map.of("embedding", EMBEDDING));

            assertThat(r.valid()).isTrue();
            verify(audit).logFaceLivenessDecision(decision(USER_ID, Event.FACE_EMBEDDING_PAIRED,
                    d -> "10.0.0.9".equals(d.ipAddress()) && "PAIRED".equals(d.binding())));
            verify(audit, never()).logFaceLivenessDecision(ofEvent(Event.FACE_EMBEDDING_UNPAIRED));
        }

        @Test
        @DisplayName("AUDIT + PUZZLE without identity binding → counted as unpaired (PUZZLE_NOT_BOUND)")
        void audit_puzzleNotBound_isUnpaired() {
            puzzleNotBound();
            embeddingMatches();

            MfaStepResult r = handler(true, "AUDIT").verify(session, user, Map.of("embedding", EMBEDDING));

            assertThat(r.valid()).isTrue();
            verify(audit).logFaceLivenessDecision(decision(USER_ID, Event.FACE_EMBEDDING_UNPAIRED,
                    d -> "PUZZLE_NOT_BOUND".equals(d.binding())));
        }

        @Test
        @DisplayName("AUDIT + bound PUZZLE on a different embedding → counted as unpaired (EMBEDDING_MISMATCH)")
        void audit_embeddingMismatch_isUnpaired() {
            puzzleBoundToOtherEmbedding();
            embeddingMatches();

            MfaStepResult r = handler(true, "AUDIT").verify(session, user, Map.of("embedding", EMBEDDING));

            assertThat(r.valid()).isTrue();
            verify(audit).logFaceLivenessDecision(decision(USER_ID, Event.FACE_EMBEDDING_UNPAIRED,
                    d -> "EMBEDDING_MISMATCH".equals(d.binding())));
        }

        @Test
        @DisplayName("AUDIT: a failing audit write never changes the login outcome")
        void audit_failureIsSwallowed() {
            unpaired();
            embeddingMatches();
            doThrow(new RuntimeException("db down"))
                    .when(audit).logFaceLivenessDecision(any());

            MfaStepResult r = handler(true, "AUDIT").verify(session, user, Map.of("embedding", EMBEDDING));

            assertThat(r.valid()).isTrue();
        }

        // ---- ENFORCE ----

        @Test
        @DisplayName("ENFORCE + unpaired + no image → FACE_IMAGE_REQUIRED challenge, verifyEmbedding never called")
        void enforce_unpaired_noImage_challenge() {
            unpaired();

            MfaStepResult r = handler(true, "ENFORCE").verify(session, user, Map.of("embedding", EMBEDDING));

            assertThat(r.isChallenge()).isTrue();
            assertThat(r.valid()).isFalse();
            assertThat(r.challengeResponse())
                    .containsEntry("status", "FACE_IMAGE_REQUIRED")
                    .containsEntry("method", "FACE")
                    .containsEntry("requiredInput", "image")
                    .containsEntry("currentStep", 2)
                    .containsEntry("totalSteps", 2)
                    .containsEntry("message", "This sign-in needs a photo from your camera, to check that a live person is there. "
                            + "Look at the camera and try again.");
            verifyNoInteractions(bio);
            verify(audit).logFaceLivenessDecision(decision(USER_ID, Event.FACE_IMAGE_REQUIRED,
                    d -> "10.0.0.9".equals(d.ipAddress())));
        }

        @Test
        @DisplayName("ENFORCE + unpaired + image present → verifyFace (PAD), verifyEmbedding never called")
        void enforce_unpaired_image_reroutes() {
            unpaired();
            imageMatches();

            MfaStepResult r = handler(true, "ENFORCE").verify(session, user,
                    Map.of("embedding", EMBEDDING, "image", IMAGE_B64));

            assertThat(r.valid()).isTrue();
            assertThat(r.isChallenge()).isFalse();
            verify(bio, times(1)).verifyFace(eq(USER_ID), any());
            verify(bio, never()).verifyEmbedding(any(), any(), any());
            verify(audit).logFaceLivenessDecision(decision(USER_ID, Event.FACE_EMBEDDING_REROUTED_TO_IMAGE));
        }

        @Test
        @DisplayName("ENFORCE + unpaired + image re-routed: SPOOF_DETECTED still hard-fails")
        void enforce_reroute_spoofFails() {
            unpaired();
            when(bio.verifyFace(eq(USER_ID), any()))
                    .thenReturn(Map.of("error_code", "SPOOF_DETECTED", "verified", true));

            MfaStepResult r = handler(true, "ENFORCE").verify(session, user,
                    Map.of("embedding", EMBEDDING, "image", IMAGE_B64));

            assertThat(r.valid()).isFalse();
            assertThat(r.isChallenge()).isFalse();
        }

        @Test
        @DisplayName("ENFORCE + unpaired + blank image → treated as no image → challenge")
        void enforce_unpaired_blankImage_challenge() {
            unpaired();

            MfaStepResult r = handler(true, "ENFORCE").verify(session, user,
                    Map.of("embedding", EMBEDDING, "image", "  "));

            assertThat(r.isChallenge()).isTrue();
            verifyNoInteractions(bio);
        }

        @Test
        @DisplayName("ENFORCE + paired (bound PUZZLE on this exact embedding) → embedding path + PAIRED audit")
        void enforce_paired_embedding() {
            paired();
            embeddingMatches();

            MfaStepResult r = handler(true, "ENFORCE").verify(session, user, Map.of("embedding", EMBEDDING));

            assertThat(r.valid()).isTrue();
            verify(bio, never()).verifyFace(any(), any());
            verify(audit).logFaceLivenessDecision(decision(USER_ID, Event.FACE_EMBEDDING_PAIRED,
                    d -> "10.0.0.9".equals(d.ipAddress()) && "PAIRED".equals(d.binding())));
        }

        @Test
        @DisplayName("ENFORCE + PUZZLE without identity binding + no image → challenge, verifyEmbedding never called")
        void enforce_puzzleNotBound_challenge() {
            puzzleNotBound();

            MfaStepResult r = handler(true, "ENFORCE").verify(session, user, Map.of("embedding", EMBEDDING));

            assertThat(r.isChallenge()).isTrue();
            assertThat(r.challengeResponse()).containsEntry("status", "FACE_IMAGE_REQUIRED");
            verifyNoInteractions(bio);
            verify(audit).logFaceLivenessDecision(decision(USER_ID, Event.FACE_IMAGE_REQUIRED,
                    d -> "PUZZLE_NOT_BOUND".equals(d.binding())));
        }

        @Test
        @DisplayName("ENFORCE: own live face on the PUZZLE, victim's embedding on FACE → challenge (EMBEDDING_MISMATCH)")
        void enforce_embeddingMismatch_challenge() {
            puzzleBoundToOtherEmbedding();

            MfaStepResult r = handler(true, "ENFORCE").verify(session, user, Map.of("embedding", EMBEDDING));

            assertThat(r.isChallenge()).isTrue();
            verifyNoInteractions(bio);
            verify(audit).logFaceLivenessDecision(decision(USER_ID, Event.FACE_IMAGE_REQUIRED,
                    d -> "EMBEDDING_MISMATCH".equals(d.binding())));
        }

        @Test
        @DisplayName("ENFORCE + embedding mismatch + image present → re-routed to the image path (PAD)")
        void enforce_embeddingMismatch_image_reroutes() {
            puzzleBoundToOtherEmbedding();
            imageMatches();

            MfaStepResult r = handler(true, "ENFORCE").verify(session, user,
                    Map.of("embedding", EMBEDDING, "image", IMAGE_B64));

            assertThat(r.valid()).isTrue();
            verify(bio, times(1)).verifyFace(eq(USER_ID), any());
            verify(bio, never()).verifyEmbedding(any(), any(), any());
            verify(audit).logFaceLivenessDecision(decision(USER_ID, Event.FACE_EMBEDDING_REROUTED_TO_IMAGE,
                    d -> "EMBEDDING_MISMATCH".equals(d.binding())));
        }

        @Test
        @DisplayName("digest: one changed value in the vector breaks the pairing")
        void digest_singleValueChange_breaksPairing() {
            when(session.getCompletedMethods()).thenReturn(List.of("PUZZLE"));
            when(session.getLivenessEmbeddingSha256()).thenReturn(LivenessEmbeddingDigest.sha256Hex(EMBEDDING));

            assertThat(FaceVerifyMfaStepHandler.pairingOf(session, List.of(0.1, 0.2, 0.3)))
                    .isEqualTo(FaceVerifyMfaStepHandler.Pairing.PAIRED);
            assertThat(FaceVerifyMfaStepHandler.pairingOf(session, List.of(0.1, 0.2, 0.30000000000000004)))
                    .isEqualTo(FaceVerifyMfaStepHandler.Pairing.EMBEDDING_MISMATCH);
            assertThat(FaceVerifyMfaStepHandler.pairingOf(session, List.of(0.1, 0.2)))
                    .isEqualTo(FaceVerifyMfaStepHandler.Pairing.EMBEDDING_MISMATCH);
        }

        @Test
        @DisplayName("ENFORCE + paired + image present → embedding path (pairing satisfied)")
        void enforce_paired_image_embeddingWins() {
            paired();
            embeddingMatches();

            MfaStepResult r = handler(true, "ENFORCE").verify(session, user,
                    Map.of("embedding", EMBEDDING, "image", IMAGE_B64));

            assertThat(r.valid()).isTrue();
            verify(bio, never()).verifyFace(any(), any());
        }

        @Test
        @DisplayName("ENFORCE via the canary list for this tenant while the global mode is AUDIT → challenge")
        void enforce_viaCanary() {
            unpaired();
            FaceVerifyMfaStepHandler h = new FaceVerifyMfaStepHandler(
                    new ClientSideEmbeddingPolicy(true, ""),
                    new FaceSampleCheck(bio, new FaceEmbeddingLivenessPolicy("AUDIT", TENANT_ID.toString()), audit));

            MfaStepResult r = h.verify(session, user, Map.of("embedding", EMBEDDING));

            assertThat(r.isChallenge()).isTrue();
            verifyNoInteractions(bio);
        }

        /** A picture leaves exactly one row, except when the rule is OFF. */
        private void assertRecordedAsPicture(String mode) {
            if ("OFF".equals(mode)) {
                verifyNoInteractions(audit);
            } else {
                assertThat(recorded()).isEqualTo(new FaceLivenessDecision(TENANT_ID, USER_ID,
                        Event.FACE_IMAGE_CHECKED, Flow.SIGN_IN, mode, Evidence.PHOTO_CHECK, Outcome.ACCEPTED,
                        null, "2/2", "10.0.0.9", "ua/1.0"));
            }
        }

        @ParameterizedTest
        @ValueSource(strings = {"OFF", "AUDIT", "ENFORCE"})
        @DisplayName("image-only payload → identical image path in every mode, recorded unless OFF")
        void imagePath_identicalInEveryMode(String mode) {
            imageMatches();

            MfaStepResult r = handler(true, mode).verify(session, user, Map.of("image", IMAGE_B64));

            assertThat(r.valid()).isTrue();
            verify(bio, times(1)).verifyFace(eq(USER_ID), any());
            verify(bio, never()).verifyEmbedding(any(), any(), any());
            assertRecordedAsPicture(mode);
        }

        @ParameterizedTest
        @ValueSource(strings = {"OFF", "AUDIT", "ENFORCE"})
        @DisplayName("image path: SPOOF_DETECTED hard-fails in every mode")
        void imagePath_spoofFailsInEveryMode(String mode) {
            when(bio.verifyFace(eq(USER_ID), any()))
                    .thenReturn(Map.of("error_code", "SPOOF_DETECTED", "verified", true));

            MfaStepResult r = handler(true, mode).verify(session, user, Map.of("image", IMAGE_B64));

            assertThat(r.valid()).isFalse();
        }

        @ParameterizedTest
        @ValueSource(strings = {"OFF", "AUDIT", "ENFORCE"})
        @DisplayName("malformed embedding → falls through to the image path in every mode, recorded as a picture")
        void malformedEmbedding_fallsThrough(String mode) {
            imageMatches();

            MfaStepResult r = handler(true, mode).verify(session, user,
                    Map.of("embedding", List.of(0.1, "x", 0.3), "image", IMAGE_B64));

            assertThat(r.valid()).isTrue();
            verify(bio, times(1)).verifyFace(eq(USER_ID), any());
            verify(bio, never()).verifyEmbedding(any(), any(), any());
            assertRecordedAsPicture(mode);
        }

        @ParameterizedTest
        @ValueSource(strings = {"OFF", "AUDIT", "ENFORCE"})
        @DisplayName("embedding path OFF (ClientSideEmbeddingPolicy) → liveness rule never applied")
        void embeddingPathOff_ruleNotApplied(String mode) {
            imageMatches();

            MfaStepResult r = handler(false, mode).verify(session, user,
                    Map.of("embedding", EMBEDDING, "image", IMAGE_B64));

            assertThat(r.valid()).isTrue();
            assertThat(r.isChallenge()).isFalse();
            assertRecordedAsPicture(mode);
        }
    }
}
