package com.fivucsas.identity.application.service;

import com.fivucsas.identity.application.dto.command.EnrollBiometricCommand;
import com.fivucsas.identity.application.dto.response.BiometricResponse;
import com.fivucsas.identity.application.port.input.EnrollBiometricUseCase;
import com.fivucsas.identity.application.port.input.ManageEnrollmentUseCase;
import com.fivucsas.identity.application.port.output.AuditLogPort;
import com.fivucsas.identity.application.port.output.BiometricServicePort;
import com.fivucsas.identity.domain.exception.BiometricEnrollmentException;
import com.fivucsas.identity.domain.exception.FaceImageRequiredException;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Event;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Evidence;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Flow;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Outcome;
import com.fivucsas.identity.domain.exception.UserNotFoundException;
import com.fivucsas.identity.domain.model.auth.AuthMethodType;
import com.fivucsas.identity.domain.repository.UserDomainRepository;
import com.fivucsas.identity.domain.repository.UserRepository;
import com.fivucsas.identity.entity.User;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import org.springframework.web.multipart.MultipartFile;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Use case service for biometric enrollment.
 *
 * Implements the EnrollBiometricUseCase input port.
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class EnrollBiometricService implements EnrollBiometricUseCase {

    private final UserRepository userRepository;
    private final UserDomainRepository userDomainRepository;
    private final BiometricServicePort biometricService;
    private final ManageEnrollmentUseCase manageEnrollmentUseCase;
    private final com.fivucsas.identity.application.port.output.EventPublisherPort eventPublisher;
    // Phase 5 (sub-project A): gates the client-side-embedding enroll path.
    // Default OFF ⇒ the legacy image enroll below is byte-identical to before.
    private final ClientSideEmbeddingPolicy clientSideEmbeddingPolicy;
    // Gap Ü2: liveness rule for embedding enrollments (an embedding carries no
    // frame, so bio cannot run enroll liveness on it). Default AUDIT = unchanged.
    private final FaceEmbeddingLivenessPolicy livenessPolicy;
    private final AuditLogPort auditLogPort;

    @Override
    @Transactional
    public BiometricResponse execute(EnrollBiometricCommand command) {
        log.info("Enrolling biometric for user: {}", command.getUserId());

        UUID userId = UUID.fromString(command.getUserId());
        User user = userRepository.findById(userId)
            .orElseThrow(() -> new UserNotFoundException(command.getUserId()));

        // ROUTING (Phase 5, sub-project A): when the client-side-embedding path is
        // ON for this tenant AND the command carries a precomputed embedding (the
        // raw image never left the device), enroll via the bio /enroll-embedding
        // endpoint. Otherwise fall through to the UNCHANGED legacy image enroll.
        // Default OFF (policy + no embedding) ⇒ identical to the pre-Phase-5
        // behaviour. LIVENESS (gap Ü2): the embedding carries no frame, so bio
        // cannot run enroll liveness on it. FaceEmbeddingLivenessPolicy decides
        // before the bio call: OFF = as before; AUDIT = as before + a
        // FACE_EMBEDDING_ENROLL_UNPAIRED audit row; ENFORCE = a self-service
        // embedding enroll is refused with FaceImageRequiredException (409
        // FACE_IMAGE_REQUIRED, the client re-enrolls with an image), while an
        // operator with biometric:enroll enrolling another user is still allowed
        // and audited (FACE_EMBEDDING_ENROLL_ON_BEHALF). A refusal is recorded too
        // (FACE_IMAGE_REQUIRED). One row per decision, after the outcome is known.
        List<Double> embedding = command.getEmbedding();
        boolean hasEmbedding = embedding != null && !embedding.isEmpty();
        Map<String, Object> response;
        // Mirror FaceVerifyMfaStepHandler's predicate exactly: an embedding is
        // routed to the new endpoint ONLY when one is present AND the policy is
        // ON for the tenant; otherwise the legacy image enroll is used unchanged.
        // Phase 6: this branch is now reachable — the JSON enroll endpoint
        // (POST /api/v1/biometric/enroll-embedding/{userId}) populates
        // command.embedding (the multipart enroll controller cannot carry a
        // List<Double>). The controller already fail-closes when the policy is
        // OFF for the tenant, so a JSON request with the flag off never reaches
        // here with an embedding; the policy re-check below is defense-in-depth.
        if (hasEmbedding && clientSideEmbeddingPolicy.isEnabledForTenant(command.getTenantId())) {
            response = enrollEmbeddingUnderLivenessRule(command, userId, embedding);
        } else {
            // Call external biometric service. Forward tenant_id +
            // client_embedding(s) so pgvector queries can be tenant-scoped and
            // D2 log-only client telemetry survives the proxy hop.
            response = biometricService.enrollFace(
                    userId,
                    command.getFaceImage(),
                    command.getTenantId(),
                    command.getClientEmbedding(),
                    command.getClientEmbeddings(),
                    command.isOptimize());
        }

        Boolean success = (Boolean) response.get("success");
        String message = (String) response.get("message");

        if (!Boolean.TRUE.equals(success)) {
            throw new BiometricEnrollmentException("Face enrollment failed: " + message);
        }

        // Update user enrollment status
        user.enrollBiometric();
        userRepository.save(user);

        // Best-effort: persist quality + liveness scores from biometric-processor
        // onto the matching user_enrollments row so the admin Enrollments table
        // can render real numbers instead of "-". Silently no-ops if the row
        // hasn't been started yet.
        try {
            manageEnrollmentUseCase.recordBiometricScores(
                userId,
                AuthMethodType.FACE,
                extractScore(response, "quality_score"),
                extractScore(response, "liveness_score"));
        } catch (Exception e) {
            log.warn("Failed to persist enrollment scores for user {}: {}", userId, e.getMessage());
        }

        log.info("Biometric enrolled successfully for user: {}", user.getId());
        eventPublisher.publishBiometricEnrolled(command.getUserId());

        return BiometricResponse.builder()
            .success(true)
            .message(message != null ? message : "Biometric enrollment successful")
            .userId(command.getUserId())
            .build();
    }

    /**
     * Gap Ü2 enrollment rule; see the comment at the call site. Throws
     * {@link FaceImageRequiredException} before any bio call when refused.
     */
    private Map<String, Object> enrollEmbeddingUnderLivenessRule(
            EnrollBiometricCommand command, UUID userId, List<Double> embedding) {
        // Decided on the principal's tenant (server-side), NOT command.getTenantId():
        // that one is the enrolled user's tenant (the bio partition), and the mode
        // follows the caller's tenant, as before.
        FaceEmbeddingLivenessPolicy.Mode mode = livenessPolicy.modeFor(command.getLivenessTenantId());
        Event event = Event.FACE_EMBEDDING_ENROLL_UNPAIRED;
        if (mode == FaceEmbeddingLivenessPolicy.Mode.ENFORCE) {
            if (!command.isOnBehalfOfOtherUser()) {
                log.info("AUDIT: embedding face enrollment refused, image required — userId={}, tenantId={}",
                        command.getUserId(), command.getLivenessTenantId());
                record(command, userId, mode, Event.FACE_IMAGE_REQUIRED, Outcome.IMAGE_REQUESTED);
                throw new FaceImageRequiredException();
            }
            log.warn("AUDIT: embedding face enrollment by an operator for another user allowed under ENFORCE — userId={}, tenantId={}",
                    command.getUserId(), command.getLivenessTenantId());
            event = Event.FACE_EMBEDDING_ENROLL_ON_BEHALF;
        }
        Outcome outcome = Outcome.UNAVAILABLE;
        try {
            Map<String, Object> response =
                    biometricService.enrollEmbedding(command.getTenantId(), userId, embedding);
            outcome = isSuccess(response) ? Outcome.ACCEPTED : Outcome.NO_VERDICT;
            return response;
        } finally {
            record(command, userId, mode, event, outcome);
        }
    }

    /** Best-effort: an audit failure never changes the enrollment. OFF records nothing. */
    private void record(EnrollBiometricCommand command, UUID userId,
                        FaceEmbeddingLivenessPolicy.Mode mode, Event event, Outcome outcome) {
        if (mode == FaceEmbeddingLivenessPolicy.Mode.OFF) {
            return;
        }
        try {
            auditLogPort.logFaceLivenessDecision(new FaceLivenessDecision(
                    uuidOrNull(command.getLivenessTenantId()), userId, event, Flow.ENROLLMENT, mode.name(),
                    Evidence.NONE, outcome, null, null, null, null));
        } catch (RuntimeException e) {
            log.warn("Failed to write {} audit event for userId={}: {}", event, userId, e.getMessage());
        }
    }

    private static UUID uuidOrNull(String value) {
        try {
            return value == null || value.isBlank() ? null : UUID.fromString(value.trim());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    @Override
    @Transactional
    public Map<String, Object> enrollFaceMulti(UUID userId,
                                               List<MultipartFile> images,
                                               String tenantId,
                                               String clientEmbedding,
                                               String clientEmbeddings,
                                               boolean optimize) {
        log.info("Multi-image biometric enrollment for user: {} ({} images, optimize: {})",
                userId, images != null ? images.size() : 0, optimize);

        // 1) Call the external biometric service. This persists the embedding
        //    in the bio face store (separate database) when it succeeds.
        Map<String, Object> result = biometricService.enrollFaceMulti(
                userId, images, tenantId, clientEmbedding, clientEmbeddings, optimize);

        // 2) Parse success ROBUSTLY. The bio proxy returns success=false on an
        //    error (errorResponse()), success=true on a clean enroll. We treat
        //    ONLY an explicit truthy value as success — NOT the previous
        //    !Boolean.FALSE.equals(...) which also flipped the flag when
        //    "success" was missing/null/non-boolean. Mirrors the voice-enroll
        //    tolerant parsing for an older bio build returning "true" as a string.
        if (!isSuccess(result)) {
            log.warn("Multi-image enrollment did not succeed for user {} — NOT flipping is_biometric_enrolled. Response: {}",
                    userId, result);
            return result;
        }

        // 3) Best-effort: persist quality + liveness scores onto the matching
        //    user_enrollments row. Inside the transaction but defensive: admin
        //    bookkeeping must never fail the enrollment.
        try {
            manageEnrollmentUseCase.recordBiometricScores(
                    userId,
                    AuthMethodType.FACE,
                    extractScore(result, "quality_score"),
                    extractScore(result, "liveness_score"));
        } catch (Exception e) {
            log.warn("Failed to persist multi-enroll scores for user {}: {}", userId, e.getMessage());
        }

        // 4) Flip is_biometric_enrolled (+ enrolled_at) in the SAME transaction
        //    as the score write, so the flag and the bio embedding can no longer
        //    drift apart on a partial failure.
        markBiometricEnrolledInternal(userId);

        return result;
    }

    /**
     * Tolerant success parsing for the loose biometric-processor response map:
     * an explicit boolean {@code true}, or the string {@code "true"} (older bio
     * builds). Anything else — including a missing/null/non-boolean value — is
     * treated as NOT a success, so the flag is never flipped speculatively.
     */
    private static boolean isSuccess(Map<String, Object> result) {
        if (result == null) {
            return false;
        }
        Object success = result.get("success");
        return Boolean.TRUE.equals(success)
                || "true".equalsIgnoreCase(String.valueOf(success));
    }

    @Override
    @Transactional
    public void markBiometricEnrolled(UUID userId) {
        markBiometricEnrolledInternal(userId);
    }

    /**
     * Flag-flip shared by {@link #markBiometricEnrolled(UUID)} and the atomic
     * {@link #enrollFaceMulti} path. NOT annotated {@code @Transactional} itself
     * so that, when called from {@code enrollFaceMulti}, it joins the caller's
     * transaction (a self-invocation would otherwise bypass the proxy and run
     * non-transactionally). The public {@code markBiometricEnrolled} keeps its
     * own transaction for external callers.
     */
    private void markBiometricEnrolledInternal(UUID userId) {
        // Uses the domain repository + domain User (hexagonal boundary: application
        // code must not depend on entity.User — see UserDomainBoundaryTest). The
        // domain->entity adapter maps is_biometric_enrolled + enrolled_at, so the flag
        // persists. `var` keeps the type as domain.model.user.User (the entity.User
        // import above is only for the single-image execute() path).
        var user = userDomainRepository.findById(userId)
            .orElseThrow(() -> new UserNotFoundException(userId.toString()));
        if (!user.hasBiometricEnrolled()) {
            user.enrollBiometric();
            userDomainRepository.save(user);
            log.info("Marked user {} biometric-enrolled (multi-image enroll path)", userId);
        }
    }

    /**
     * Extract a 0..1 score from the biometric-processor response. Tolerates
     * Number, numeric string, or absent / null values. Returns null when the
     * value is missing or unparseable so the DB CHECK constraint isn't tripped.
     * Values in (1, 100] are rescaled assuming 0..100 percent style; out-of-
     * range values are clamped to [0, 1].
     */
    public static BigDecimal extractScore(Map<String, Object> response, String key) {
        if (response == null) {
            return null;
        }
        Object raw = response.get(key);
        if (raw == null) {
            return null;
        }
        try {
            BigDecimal value;
            if (raw instanceof Number n) {
                value = BigDecimal.valueOf(n.doubleValue());
            } else {
                value = new BigDecimal(raw.toString().trim());
            }
            if (value.compareTo(BigDecimal.ONE) > 0
                    && value.compareTo(BigDecimal.valueOf(100)) <= 0) {
                value = value.divide(BigDecimal.valueOf(100), 4, RoundingMode.HALF_UP);
            }
            if (value.compareTo(BigDecimal.ZERO) < 0) {
                return BigDecimal.ZERO;
            }
            if (value.compareTo(BigDecimal.ONE) > 0) {
                return BigDecimal.ONE;
            }
            return value.setScale(4, RoundingMode.HALF_UP);
        } catch (NumberFormatException ex) {
            return null;
        }
    }
}
