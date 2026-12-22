package com.fivucsas.identity.application.service.biometric;

import com.fivucsas.identity.application.dto.command.EnrollEmbeddingRequest;
import com.fivucsas.identity.application.dto.command.VoiceEnrollEmbeddingRequest;
import com.fivucsas.identity.application.service.mfa.MfaStepInputValidator;
import com.fivucsas.identity.domain.model.auth.AuthMethodType;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class EmbeddingFormatTest {

    private static final Validator VALIDATOR = Validation.buildDefaultValidatorFactory().getValidator();

    @ParameterizedTest
    @EnumSource(EmbeddingFormat.class)
    void rightLengthAndRange_isUsable(EmbeddingFormat format) {
        assertThat(format.problemOf(Collections.nCopies(format.dimension(), -0.5))).isNull();
        assertThat(format.problemOf(Collections.nCopies(format.dimension(), 1000))).isNull();
        assertThat(format.problemOf(Collections.nCopies(format.dimension() - 1, 0.5))).isNotNull();
        assertThat(format.problemOf(Collections.nCopies(format.dimension(), "0.5"))).isNotNull();
    }

    @ParameterizedTest
    @ValueSource(doubles = {1e39, -1e39, 1000.1, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY, Double.NaN})
    void valueOutOfRange_isRefusedAtEveryEntrance(double value) {
        List<Double> face = withLast(512, value);
        List<Double> voice = withLast(256, value);

        assertThat(EmbeddingFormat.FACE.problemOf(face)).isNotNull();
        assertThat(MfaStepInputValidator.validate(AuthMethodType.FACE, Map.of("embedding", face))).isNotNull();
        assertThat(MfaStepInputValidator.validate(AuthMethodType.VOICE, Map.of("embedding", voice))).isNotNull();
        assertThat(VALIDATOR.validate(new EnrollEmbeddingRequest(face, null))).isNotEmpty();
        assertThat(VALIDATOR.validate(new VoiceEnrollEmbeddingRequest(voice, null, null))).isNotEmpty();
    }

    @Test
    void usableRequests_haveNoViolation() {
        assertThat(VALIDATOR.validate(new EnrollEmbeddingRequest(withLast(512, 0.2), null))).isEmpty();
        assertThat(VALIDATOR.validate(new VoiceEnrollEmbeddingRequest(withLast(256, 0.2), null, null))).isEmpty();
    }

    private static List<Double> withLast(int length, double value) {
        List<Double> values = new java.util.ArrayList<>(Collections.nCopies(length - 1, 0.1));
        values.add(value);
        return values;
    }
}
