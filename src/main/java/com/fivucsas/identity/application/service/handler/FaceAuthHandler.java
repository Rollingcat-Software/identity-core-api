package com.fivucsas.identity.application.service.handler;

import com.fivucsas.identity.application.service.liveness.FaceSampleCheck;
import com.fivucsas.identity.application.service.liveness.FaceSampleCheck.Attempt;
import com.fivucsas.identity.application.service.liveness.FaceVerdict;
import com.fivucsas.identity.application.service.mfa.MfaFailureNotice;
import com.fivucsas.identity.domain.model.auth.AuthMethodType;
import com.fivucsas.identity.entity.AuthFlowStep;
import com.fivucsas.identity.entity.AuthSession;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.Set;

@Component
@RequiredArgsConstructor
@Slf4j
public class FaceAuthHandler implements AuthMethodHandler {

    private final FaceSampleCheck faceSampleCheck;

    @Override
    public AuthMethodType getMethodType() {
        return AuthMethodType.FACE;
    }

    @Override
    public StepResult validate(AuthSession session, AuthFlowStep step, Map<String, Object> data) {
        String imageBase64 = (String) data.get("image");

        if (imageBase64 == null || imageBase64.isEmpty()) {
            return StepResult.failure("Face image is required");
        }

        if (session.getUser() == null) {
            return StepResult.failure("User must be identified before face verification");
        }

        // Cache the user-id once — keeps the entity.User boundary surface (ArchUnit
        // UserDomainBoundaryTest) to a single call site within this method.
        java.util.UUID userId = session.getUser().getId();

        try {
            FaceVerdict verdict = faceSampleCheck.picture(new Attempt(
                    session.getTenant() != null ? session.getTenant().getId() : null, userId,
                    null, session.getIpAddress(), session.getUserAgent()), imageBase64);
            if (verdict.accepted()) {
                return StepResult.success(Map.of("verified", "true"));
            }
            MfaFailureNotice notice = MfaFailureNotice.forReason(verdict.failureReason());
            return StepResult.failure(notice != null ? notice.message() : "Face verification failed");
        } catch (Exception e) {
            log.error("Face verification error for session: {}", session.getId(), e);
            return StepResult.failure("Face verification service unavailable");
        }
    }

    @Override
    public boolean requiresEnrollment() {
        return true;
    }

    @Override
    public Set<String> requiredDataFields() {
        return Set.of("image");
    }
}
