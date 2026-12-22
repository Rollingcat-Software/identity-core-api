package com.fivucsas.identity.application.service.biometric;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class BiometricVerdictTest {

    @Test
    void onlyTheVerifiedFieldAccepts() {
        assertThat(BiometricVerdict.of(Map.of("verified", true))).isEqualTo(BiometricVerdict.VERIFIED);
        assertThat(BiometricVerdict.of(Map.of("verified", false, "confidence", 0.99)))
                .isEqualTo(BiometricVerdict.NOT_VERIFIED);
        assertThat(BiometricVerdict.of(Map.of("confidence", 0.99))).isEqualTo(BiometricVerdict.NO_VERDICT);
        assertThat(BiometricVerdict.of(null)).isEqualTo(BiometricVerdict.NO_VERDICT);
    }

    @ParameterizedTest
    @ValueSource(strings = {"SPOOF_DETECTED", "LIVENESS_FAILED", "ANTISPOOF_BLOCKED"})
    void spoofCodes_winOverTheVerifiedField(String code) {
        assertThat(BiometricVerdict.of(Map.of("error_code", code, "verified", true)))
                .isEqualTo(BiometricVerdict.SPOOF);
    }

    @Test
    void outage_isNotJudged_everyOtherCodeIsNoVerdict() {
        assertThat(BiometricVerdict.of(Map.of("error_code", "SERVICE_UNAVAILABLE")))
                .isEqualTo(BiometricVerdict.NOT_JUDGED);
        assertThat(BiometricVerdict.of(Map.of("error_code", "FACE_NOT_DETECTED")))
                .isEqualTo(BiometricVerdict.NO_VERDICT);
        Map<String, Object> nullCode = new HashMap<>();
        nullCode.put("error_code", null);
        nullCode.put("verified", true);
        assertThat(BiometricVerdict.of(nullCode)).isEqualTo(BiometricVerdict.VERIFIED);
    }
}
