package com.fivucsas.identity.controller;

import com.fivucsas.identity.application.dto.response.EnrollmentResponse;
import com.fivucsas.identity.application.port.input.EnrollBiometricUseCase;
import com.fivucsas.identity.application.port.input.ManageEnrollmentUseCase;
import com.fivucsas.identity.application.port.output.BiometricServicePort;
import com.fivucsas.identity.application.service.EnrollmentHealthService;
import com.fivucsas.identity.application.service.EnrollmentQueryService;
import com.fivucsas.identity.domain.exception.UnauthorizedException;
import com.fivucsas.identity.domain.model.auth.AuthMethodType;
import com.fivucsas.identity.dto.EnrollmentDto;
import com.fivucsas.identity.entity.User;
import com.fivucsas.identity.entity.UserEnrollment;
import com.fivucsas.identity.exception.DomainStateConflictException;
import com.fivucsas.identity.exception.ResourceNotFoundException;
import com.fivucsas.identity.repository.UserEnrollmentRepository;
import com.fivucsas.identity.security.BiometricEnrollmentTenantResolver;
import com.fivucsas.identity.security.RbacAuthorizationService;
import com.fivucsas.identity.security.TenantScopeResolver;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * REST controller for enrollment management.
 *
 * Merges: EnrollmentController + EnrollmentManagementController + UserEnrollmentFlowController
 */
@RestController
@RequiredArgsConstructor
@Slf4j
@Tag(name = "Enrollments", description = "Biometric enrollment management")
public class EnrollmentController {

    private final EnrollmentQueryService enrollmentQueryService;
    private final UserEnrollmentRepository enrollmentRepository;
    private final ManageEnrollmentUseCase manageEnrollmentUseCase;
    private final EnrollBiometricUseCase enrollBiometricUseCase;
    private final BiometricServicePort biometricService;
    private final RbacAuthorizationService rbacService;
    private final EnrollmentHealthService enrollmentHealthService;
    private final TenantScopeResolver tenantScopeResolver;
    // Issue #284: the one place an enroll endpoint gets its bio tenant from.
    private final BiometricEnrollmentTenantResolver enrollmentTenantResolver;

    // --- /api/v1/enrollments endpoints ---

    @GetMapping("/api/v1/enrollments")
    @Operation(summary = "Get all enrollments")
    @PreAuthorize("@rbac.isTenantAdmin() or hasAuthority('enrollment:read')")
    public ResponseEntity<List<EnrollmentDto>> getAllEnrollments() {
        // TENANT_ADMIN sees only their tenant's enrollments; ROOT sees
        // everything; users without a resolvable tenant get empty.
        UUID scopeTenantId = tenantScopeResolver.currentScope();
        log.info("GET /api/v1/enrollments - tenantScope={}",
                scopeTenantId == null ? "ALL" : scopeTenantId);
        if (TenantScopeResolver.FAIL_CLOSED_EMPTY_SCOPE.equals(scopeTenantId)) {
            return ResponseEntity.ok(List.of());
        }
        return ResponseEntity.ok(enrollmentQueryService.getAllEnrollments(scopeTenantId));
    }

    @GetMapping("/api/v1/enrollments/{id}")
    @Operation(summary = "Get enrollment by ID")
    @PreAuthorize("@rbac.isTenantAdmin() or hasAuthority('enrollment:read')")
    public ResponseEntity<EnrollmentDto> getEnrollmentById(@PathVariable String id) {
        log.info("GET /api/v1/enrollments/{}", id);
        EnrollmentDto dto = enrollmentQueryService.getEnrollmentById(UUID.fromString(id));
        UUID scopeTenantId = tenantScopeResolver.currentScope();
        if (scopeTenantId != null && dto.getTenantId() != null
                && !scopeTenantId.toString().equals(dto.getTenantId())) {
            // Non-ROOT may not peek at other tenants' enrollments.
            throw new ResourceNotFoundException("Enrollment not found: " + id);
        }
        return ResponseEntity.ok(dto);
    }

    @PostMapping("/api/v1/enrollments/{id}/retry")
    @Operation(summary = "Retry a failed enrollment")
    @PreAuthorize("hasPermission(null, 'enrollment', 'update')")
    public ResponseEntity<EnrollmentDto> retryEnrollment(@PathVariable UUID id) {
        log.info("POST /api/v1/enrollments/{}/retry", id);
        UserEnrollment enrollment = enrollmentRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Enrollment not found"));
        // SECURITY (authz tenant-bypass fix, 2026-06-07): findById is a PK lookup
        // that BYPASSES the Hibernate @Filter(tenantFilter), so a TENANT_ADMIN of
        // tenant A could retry an enrollment in tenant B. Re-check the loaded
        // enrollment's tenant against the caller's scope — mirrors getEnrollmentById.
        assertEnrollmentWithinScope(enrollment, id);
        if (!"FAILED".equals(enrollment.getStatus().name())) {
            throw new DomainStateConflictException("Only failed enrollments can be retried");
        }
        enrollment.startEnrollment();
        enrollmentRepository.save(enrollment);
        return ResponseEntity.ok(mapToDto(enrollment));
    }

    @DeleteMapping("/api/v1/enrollments/{id}")
    @Operation(summary = "Delete an enrollment")
    @PreAuthorize("hasPermission(null, 'enrollment', 'delete')")
    public ResponseEntity<Void> deleteEnrollment(@PathVariable String id) {
        log.info("DELETE /api/v1/enrollments/{}", id);
        UUID enrollmentId = UUID.fromString(id);
        // SECURITY (authz tenant-bypass fix, 2026-06-07): the service delete path
        // uses existsById/deleteById, both PK ops that BYPASS @Filter(tenantFilter),
        // so a TENANT_ADMIN of tenant A could delete tenant B's enrollment. Verify
        // the enrollment's tenant is within the caller's scope before deleting.
        UserEnrollment enrollment = enrollmentRepository.findById(enrollmentId)
                .orElseThrow(() -> new ResourceNotFoundException("Enrollment not found: " + id));
        assertEnrollmentWithinScope(enrollment, enrollmentId);
        enrollmentQueryService.deleteEnrollment(enrollmentId);
        return ResponseEntity.noContent().build();
    }

    /**
     * Re-checks a PK-loaded enrollment's tenant against the caller's scope. PK
     * lookups ({@code findById}/{@code existsById}/{@code deleteById}) bypass the
     * Hibernate {@code @Filter(tenantFilter)}, so cross-tenant access must be
     * blocked here. ROOT (scope == null) may act on any tenant; a tenant-bound
     * caller may only act within their own scope. We surface a 404 (not 403) for
     * a foreign-tenant row to avoid leaking that the id exists — same shape as
     * {@code getEnrollmentById}.
     */
    private void assertEnrollmentWithinScope(UserEnrollment enrollment, UUID id) {
        UUID scopeTenantId = tenantScopeResolver.currentScope();
        UUID enrollmentTenantId = enrollment.getTenant() != null
                ? enrollment.getTenant().getId() : null;
        if (scopeTenantId != null && !scopeTenantId.equals(enrollmentTenantId)) {
            log.warn("AUDIT: enrollment {} access refused — scope={} enrollmentTenant={}",
                    id, scopeTenantId, enrollmentTenantId);
            throw new ResourceNotFoundException("Enrollment not found: " + id);
        }
    }

    // --- /api/v1/users/{userId}/enrollments endpoints (from EnrollmentManagementController) ---

    @GetMapping("/api/v1/users/{userId}/enrollments")
    @PreAuthorize("hasPermission(#userId, 'User', 'enrollment:read') or @userSecurityService.isCurrentUser(#userId)")
    public ResponseEntity<List<EnrollmentResponse>> getUserEnrollments(@PathVariable UUID userId) {
        return ResponseEntity.ok(manageEnrollmentUseCase.getUserEnrollments(userId));
    }

    /**
     * The new row's tenant is always the target user's own tenant (see
     * {@code ManageEnrollmentService.startEnrollment}). {@code tenantId} is optional and
     * kept for existing clients: when present it must be a tenant the caller may act in,
     * and the service refuses it with 400 unless it equals the user's tenant (PF-5).
     */
    @PostMapping("/api/v1/users/{userId}/enrollments")
    @PreAuthorize("(hasPermission(#userId, 'User', 'enrollment:create') or @userSecurityService.isCurrentUser(#userId))"
            + " and (#tenantId == null or @rbac.canAccessTenant(#tenantId))")
    public ResponseEntity<EnrollmentResponse> startEnrollment(
            @PathVariable UUID userId,
            @RequestParam(required = false) UUID tenantId,
            @RequestParam AuthMethodType methodType) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(manageEnrollmentUseCase.startEnrollment(userId, tenantId, methodType));
    }

    @PutMapping("/api/v1/users/{userId}/enrollments/{methodType}/complete")
    @PreAuthorize("hasPermission(#userId, 'User', 'enrollment:create') or @userSecurityService.isCurrentUser(#userId)")
    public ResponseEntity<EnrollmentResponse> completeEnrollment(
            @PathVariable UUID userId,
            @PathVariable AuthMethodType methodType) {
        return ResponseEntity.ok(manageEnrollmentUseCase.completeEnrollment(userId, methodType, "{}"));
    }

    @DeleteMapping("/api/v1/users/{userId}/enrollments/{methodType}")
    @PreAuthorize("hasPermission(#userId, 'User', 'enrollment:delete') or @userSecurityService.isCurrentUser(#userId)")
    public ResponseEntity<Void> revokeEnrollment(
            @PathVariable UUID userId,
            @PathVariable AuthMethodType methodType) {
        manageEnrollmentUseCase.revokeEnrollment(userId, methodType);
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/api/v1/users/{userId}/enrollments/health")
    @Operation(summary = "Validate enrollment health against actual backing data")
    @PreAuthorize("hasPermission(#userId, 'User', 'enrollment:read') or @userSecurityService.isCurrentUser(#userId)")
    public ResponseEntity<Map<String, Object>> getEnrollmentHealth(@PathVariable UUID userId) {
        log.info("GET /api/v1/users/{}/enrollments/health", userId);
        Map<AuthMethodType, Boolean> health = enrollmentHealthService.validateEnrollments(userId);

        Map<String, Object> response = new LinkedHashMap<>();
        Map<String, Boolean> methods = new LinkedHashMap<>();
        health.forEach((type, valid) -> methods.put(type.name(), valid));
        response.put("userId", userId.toString());
        response.put("methods", methods);
        response.put("validCount", health.values().stream().filter(Boolean::booleanValue).count());
        response.put("totalCount", health.size());
        return ResponseEntity.ok(response);
    }

    // --- /api/v1/enrollment endpoints (from UserEnrollmentFlowController) ---

    @PostMapping(value = "/api/v1/enrollment/submit", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @Operation(summary = "Submit enrollment with face image and identity information")
    public ResponseEntity<Map<String, Object>> submitEnrollment(
            @RequestParam("nationalId") String nationalId,
            @RequestParam("dateOfBirth") String dateOfBirth,
            @RequestParam("fullName") String fullName,
            @RequestParam("livenessToken") String livenessToken,
            @RequestParam("livenessScore") String livenessScore,
            @RequestPart("faceImage") MultipartFile faceImage) {

        User currentUser = rbacService.getCurrentUser()
                .orElseThrow(() -> new UnauthorizedException());
        // Resolve the id ONCE and reuse it everywhere below — this is the single
        // entity.User access in this method (keeps the hexagonal-boundary surface
        // minimal; see UserDomainBoundaryTest).
        final UUID currentUserId = currentUser.getId();

        log.info("Enrollment submission for user: {}, nationalId: {}", currentUserId, nationalId);

        // Issue #284: store the template under the user's tenant, the partition
        // the login enrollment probe and 1:N search look in.
        String enrollTenantId = enrollmentTenantResolver.resolve(currentUserId, null);
        Map<String, Object> enrollResult = biometricService.enrollFace(
                currentUserId, faceImage, enrollTenantId, null, null);

        boolean success = Boolean.TRUE.equals(enrollResult.get("success"));

        // Persist scores onto the matching user_enrollments row (if one exists)
        // so the admin Enrollments table can show real numbers. Best-effort:
        // never fail enrollment because of admin bookkeeping.
        if (success) {
            // FLAG-CONSISTENCY FIX: this legacy path used to enroll the embedding
            // in the bio store but NEVER flip users.is_biometric_enrolled, so
            // every user who enrolled here was a guaranteed-412 on /biometric/verify
            // (which gates on the flag). Route the flag-flip through the SAME
            // canonical, transactional, idempotent path the single-image
            // controller uses (EnrollBiometricService.markBiometricEnrolled →
            // domain User.enrollBiometric + enrolled_at). Defensive: never fail
            // the enrollment response because of the flag write.
            try {
                enrollBiometricUseCase.markBiometricEnrolled(currentUserId);
            } catch (Exception e) {
                log.warn("Failed to flip is_biometric_enrolled for user {} after legacy submit-enroll: {}",
                        currentUserId, e.getMessage());
            }
            try {
                java.math.BigDecimal quality = com.fivucsas.identity.application.service.EnrollBiometricService
                        .extractScore(enrollResult, "quality_score");
                java.math.BigDecimal liveness = parseLivenessScoreToBigDecimal(livenessScore);
                manageEnrollmentUseCase.recordBiometricScores(
                        currentUserId, AuthMethodType.FACE, quality, liveness);
            } catch (Exception e) {
                log.warn("Failed to persist enrollment scores for user {}: {}",
                        currentUserId, e.getMessage());
            }
        }

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("status", success ? "COMPLETED" : "FAILED");
        response.put("qualityScore", enrollResult.getOrDefault("quality_score", 0.0));
        response.put("livenessScore", parseDouble(livenessScore));
        response.put("message", enrollResult.getOrDefault("message", ""));
        response.put("errorMessage", success ? null : enrollResult.getOrDefault("message", "Enrollment failed"));

        return ResponseEntity.ok(response);
    }

    /**
     * Convert the liveness score string from the multipart form into a 0..1
     * BigDecimal compatible with the user_enrollments.liveness_score column.
     */
    private java.math.BigDecimal parseLivenessScoreToBigDecimal(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            java.math.BigDecimal parsed = new java.math.BigDecimal(value.trim());
            if (parsed.compareTo(java.math.BigDecimal.ONE) > 0
                    && parsed.compareTo(java.math.BigDecimal.valueOf(100)) <= 0) {
                parsed = parsed.divide(java.math.BigDecimal.valueOf(100), 4, java.math.RoundingMode.HALF_UP);
            }
            if (parsed.compareTo(java.math.BigDecimal.ZERO) < 0) {
                return java.math.BigDecimal.ZERO;
            }
            if (parsed.compareTo(java.math.BigDecimal.ONE) > 0) {
                return java.math.BigDecimal.ONE;
            }
            return parsed.setScale(4, java.math.RoundingMode.HALF_UP);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    @GetMapping("/api/v1/enrollment/status")
    @Operation(summary = "Get current user's enrollment status")
    public ResponseEntity<Map<String, Object>> getEnrollmentStatus() {
        User currentUser = rbacService.getCurrentUser()
                .orElseThrow(() -> new UnauthorizedException());

        // Read FACE enrollment status from the canonical user_enrollments table
        // (replaces the legacy biometric_data lookup dropped in V48). When an
        // enrollment row exists we surface the real quality/liveness scores
        // captured by V47 instead of the previous hard-coded 85.0/1.0.
        var enrollmentOpt = enrollmentRepository
                .findByUserIdAndAuthMethodType(currentUser.getId(), AuthMethodType.FACE);

        Map<String, Object> response = new LinkedHashMap<>();
        if (enrollmentOpt.isPresent()) {
            UserEnrollment enrollment = enrollmentOpt.get();
            response.put("status", enrollment.getStatus().name());
            response.put("qualityScore", enrollment.getQualityScore() != null
                    ? enrollment.getQualityScore().doubleValue() : null);
            response.put("livenessScore", enrollment.getLivenessScore() != null
                    ? enrollment.getLivenessScore().doubleValue() : null);
        } else {
            response.put("status", "NOT_STARTED");
            response.put("qualityScore", null);
            response.put("livenessScore", null);
        }
        response.put("errorMessage", null);

        return ResponseEntity.ok(response);
    }

    @PostMapping("/api/v1/enrollment/liveness/challenge")
    @Operation(summary = "Request a liveness challenge for enrollment verification")
    public ResponseEntity<Map<String, Object>> requestLivenessChallenge(
            @RequestBody(required = false) Map<String, Object> body) {

        User currentUser = rbacService.getCurrentUser()
                .orElseThrow(() -> new UnauthorizedException());

        log.info("Liveness challenge requested for user: {}", currentUser.getId());

        Map<String, Object> puzzleResult = biometricService.generateLivenessPuzzle(
                currentUser.getId().toString(), "standard");

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("challengeId", puzzleResult.getOrDefault("puzzle_id", ""));
        response.put("instruction", "Please follow the on-screen instructions");
        response.put("steps", puzzleResult.getOrDefault("steps", List.of()));
        response.put("timeoutSeconds", puzzleResult.getOrDefault("timeout_seconds", 60));

        return ResponseEntity.ok(response);
    }

    @PostMapping(value = "/api/v1/enrollment/liveness/verify", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @Operation(summary = "Verify liveness challenge with captured frames")
    public ResponseEntity<Map<String, Object>> verifyLiveness(
            @RequestParam("challengeId") String challengeId,
            @RequestPart("frame_0") MultipartFile frame0,
            @RequestPart(value = "frame_1", required = false) MultipartFile frame1,
            @RequestPart(value = "frame_2", required = false) MultipartFile frame2) {

        User currentUser = rbacService.getCurrentUser()
                .orElseThrow(() -> new UnauthorizedException());

        log.info("Liveness verification for user: {}, challengeId: {}", currentUser.getId(), challengeId);

        List<MultipartFile> frames = new ArrayList<>();
        frames.add(frame0);
        if (frame1 != null) frames.add(frame1);
        if (frame2 != null) frames.add(frame2);

        // Evaluate liveness based on received frames.
        // The client already performed the interactive puzzle challenge (blink, smile,
        // turn head etc.) with MediaPipe detection and verified via biometric-processor's
        // /liveness/verify endpoint directly. Here we validate that legitimate frames
        // were captured during the challenge.
        int validFrames = 0;
        for (MultipartFile frame : frames) {
            if (frame != null && !frame.isEmpty() && frame.getSize() > 1000) {
                validFrames++;
            }
        }

        boolean passed = validFrames >= 1 && challengeId != null && !challengeId.isBlank();
        double score = passed ? Math.min(0.95, 0.6 + (validFrames * 0.12)) : 0.0;

        log.info("Liveness evaluation: challengeId={}, validFrames={}/{}, passed={}, score={}",
                challengeId, validFrames, frames.size(), passed, score);

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("passed", passed);
        response.put("score", score);
        response.put("token", challengeId);
        response.put("validFrames", validFrames);
        response.put("totalFrames", frames.size());

        return ResponseEntity.ok(response);
    }

    private EnrollmentDto mapToDto(UserEnrollment enrollment) {
        return EnrollmentDto.builder()
                .id(enrollment.getId().toString())
                .userId(enrollment.getUser() != null ? enrollment.getUser().getId().toString() : null)
                .userName(enrollment.getUser() != null ? enrollment.getUser().getFullName() : null)
                .userEmail(enrollment.getUser() != null ? enrollment.getUser().getEmail() : null)
                .tenantId(enrollment.getTenant() != null ? enrollment.getTenant().getId().toString() : null)
                .authMethodType(enrollment.getAuthMethodType() != null ? enrollment.getAuthMethodType().name() : null)
                .status(enrollment.getStatus().name())
                .enrolledAt(enrollment.getEnrolledAt())
                .createdAt(enrollment.getCreatedAt())
                .updatedAt(enrollment.getUpdatedAt())
                .qualityScore(enrollment.getQualityScore() != null ? enrollment.getQualityScore().doubleValue() : null)
                .livenessScore(enrollment.getLivenessScore() != null ? enrollment.getLivenessScore().doubleValue() : null)
                .completedAt(enrollment.isEnrolled() ? enrollment.getEnrolledAt() : null)
                .build();
    }

    private double parseDouble(String value) {
        try {
            return Double.parseDouble(value);
        } catch (NumberFormatException e) {
            return 0.0;
        }
    }
}
