package com.fivucsas.identity.infrastructure.adapter;

import org.springframework.core.ParameterizedTypeReference;
import org.springframework.web.client.RestClientResponseException;

import java.util.Map;

/**
 * Reads the error report of a biometric-processor answer. The processor names the cause
 * in {@code error_code}, at the top level (domain errors, middleware) or inside
 * {@code detail} (route errors); some route errors carry only a {@code detail} text.
 */
final class ProcessorError {

    private static final ParameterizedTypeReference<Map<String, Object>> BODY_TYPE =
            new ParameterizedTypeReference<>() {};

    private ProcessorError() {
    }

    /** @return the processor's {@code error_code}, or null when the answer names none */
    static String codeOf(RestClientResponseException e) {
        Map<String, Object> body = bodyOf(e);
        if (body == null) {
            return null;
        }
        Object code = body.get("error_code");
        if (code == null && body.get("detail") instanceof Map<?, ?> detail) {
            code = detail.get("error_code");
        }
        return code instanceof String text && !text.isBlank() ? text : null;
    }

    /** Whether the body was written by the processor itself, not by a proxy in front of it. */
    static boolean isErrorReport(RestClientResponseException e) {
        Map<String, Object> body = bodyOf(e);
        return body != null && (body.containsKey("error_code") || body.containsKey("detail"));
    }

    private static Map<String, Object> bodyOf(RestClientResponseException e) {
        try {
            return e.getResponseBodyAs(BODY_TYPE);
        } catch (RuntimeException notJson) {
            return null;
        }
    }
}
