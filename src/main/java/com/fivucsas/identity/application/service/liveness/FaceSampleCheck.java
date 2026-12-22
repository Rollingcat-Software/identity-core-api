package com.fivucsas.identity.application.service.liveness;

import com.fivucsas.identity.application.port.output.AuditLogPort;
import com.fivucsas.identity.application.port.output.BiometricServicePort;
import com.fivucsas.identity.application.service.FaceEmbeddingLivenessPolicy;
import com.fivucsas.identity.application.service.FaceEmbeddingLivenessPolicy.Mode;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Event;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Evidence;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Flow;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Outcome;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * The one way a face sample is checked for a sign-in, whichever endpoint received it:
 * ask the biometric processor, apply the rule of an enforced tenant, and record ONE
 * audit row per decision after the outcome is known ({@link FaceLivenessDecision}).
 *
 * <p>A picture accepted for an ENFORCE tenant also needs the processor's own statement
 * that it checked for a live person ({@link FaceVerdict#requirePhotoCheck()}). A
 * processor that is down is recorded as UNAVAILABLE and is never an acceptance.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class FaceSampleCheck {

    private final BiometricServicePort biometricService;
    private final FaceEmbeddingLivenessPolicy policy;
    private final AuditLogPort auditLogPort;

    /**
     * Who submitted the sample, and where.
     *
     * @param tenantId server-side tenant of the sign-in; its policy decides
     * @param step     "2/3" style position in the sign-in, or null
     */
    public record Attempt(UUID tenantId, UUID userId, String step, String ipAddress, String userAgent) {
    }

    public boolean enforced(UUID tenantId) {
        return policy.modeFor(tenantId) == Mode.ENFORCE;
    }

    /** A picture that was submitted as such. */
    public FaceVerdict picture(Attempt attempt, String base64Image) {
        return picture(attempt, Event.FACE_IMAGE_CHECKED, null, base64Image);
    }

    /** A picture: the processor checks for a live person first, then compares the face. */
    public FaceVerdict picture(Attempt attempt, Event event, String pairing, String base64Image) {
        MultipartFile file = new FaceImage(Base64.getDecoder().decode(
                base64Image.substring(base64Image.indexOf(',') + 1)));
        FaceVerdict verdict = ask(attempt, event, pairing,
                () -> biometricService.verifyFace(attempt.userId(), file));
        if (enforced(attempt.tenantId())) {
            verdict = verdict.requirePhotoCheck();
        }
        return conclude(attempt, event, pairing, verdict, verdict.evidence());
    }

    /** An embedding: nothing in it can be checked for a live person, so the proof is what came before it. */
    public FaceVerdict embedding(Attempt attempt, boolean paired, String pairing, List<Double> embedding) {
        Event event = paired ? Event.FACE_EMBEDDING_PAIRED : Event.FACE_EMBEDDING_UNPAIRED;
        String tenantId = attempt.tenantId() != null ? attempt.tenantId().toString() : null;
        FaceVerdict verdict = ask(attempt, event, pairing,
                () -> biometricService.verifyEmbedding(tenantId, attempt.userId(), embedding));
        return conclude(attempt, event, pairing, verdict, paired ? Evidence.ATTESTED_PUZZLE : Evidence.NONE);
    }

    /** An embedding without a proof was sent back with the request for a picture. */
    public void pictureRequested(Attempt attempt, String pairing) {
        record(attempt, Event.FACE_IMAGE_REQUIRED, pairing, Evidence.NONE, Outcome.IMAGE_REQUESTED);
    }

    /** A call that throws is recorded as unavailable and stays an error. */
    private FaceVerdict ask(Attempt attempt, Event event, String pairing, Supplier<Map<String, Object>> call) {
        try {
            return FaceVerdict.of(call.get());
        } catch (RuntimeException e) {
            record(attempt, event, pairing, Evidence.NONE, Outcome.UNAVAILABLE);
            throw e;
        }
    }

    private FaceVerdict conclude(Attempt attempt, Event event, String pairing,
                                 FaceVerdict verdict, Evidence evidence) {
        record(attempt, event, pairing, evidence, verdict.outcome());
        if (!verdict.accepted()) {
            log.warn("AUDIT: face check refused ({}): {} — userId={}",
                    event, verdict.failureReason(), attempt.userId());
        }
        return verdict;
    }

    /**
     * Best-effort audit row (never the picture or the embedding). An audit failure must
     * never change the sign-in outcome. OFF records nothing.
     */
    private void record(Attempt attempt, Event event, String pairing, Evidence evidence, Outcome outcome) {
        Mode mode = policy.modeFor(attempt.tenantId());
        if (mode == Mode.OFF) {
            return;
        }
        try {
            auditLogPort.logFaceLivenessDecision(new FaceLivenessDecision(
                    attempt.tenantId(), attempt.userId(), event, Flow.SIGN_IN, mode.name(),
                    evidence, outcome, pairing, attempt.step(), attempt.ipAddress(), attempt.userAgent()));
        } catch (RuntimeException e) {
            log.warn("Failed to write {} audit event for userId={}: {}", event, attempt.userId(), e.getMessage());
        }
    }

    private record FaceImage(byte[] bytes) implements MultipartFile {
        @Override public String getName() { return "file"; }
        @Override public String getOriginalFilename() { return "face.jpg"; }
        @Override public String getContentType() { return "image/jpeg"; }
        @Override public boolean isEmpty() { return bytes.length == 0; }
        @Override public long getSize() { return bytes.length; }
        @Override public byte[] getBytes() { return bytes; }
        @Override public InputStream getInputStream() { return new ByteArrayInputStream(bytes); }
        @Override public void transferTo(File dest) throws IOException { Files.write(dest.toPath(), bytes); }
    }
}
