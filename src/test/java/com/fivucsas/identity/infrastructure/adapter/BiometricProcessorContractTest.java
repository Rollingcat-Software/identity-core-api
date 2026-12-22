package com.fivucsas.identity.infrastructure.adapter;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Contract test between {@link BiometricServiceAdapter} and the committed
 * biometric-processor OpenAPI snapshot
 * ({@code src/test/resources/contracts/biometric-processor-openapi.json}).
 *
 * <p>Every path, HTTP method, request field and response field the adapter
 * relies on must exist in the snapshot. The snapshot is refreshed by hand from
 * biometric-processor main; when its schema changes and the adapter does not,
 * this test fails.</p>
 *
 * <p><b>Source commit:</b> biometric-processor main at
 * {@code ee0ddc785dd5e6ad6db94c7a999ac3a939c5b432} (2026-12-07).</p>
 *
 * <p><b>Exact refresh command</b> (run from a clean biometric-processor
 * checkout at the source commit, replacing the repository root path):</p>
 * <pre>
 * git -C /path/to/biometric-processor checkout ee0ddc785dd5e6ad6db94c7a999ac3a939c5b432
 * (cd /path/to/biometric-processor &amp;&amp; python -c "import json; from app.main import app; print(json.dumps(app.openapi(), indent=2, sort_keys=True))") &gt; identity-core-api/src/test/resources/contracts/biometric-processor-openapi.json
 * </pre>
 */
@DisplayName("BiometricServiceAdapter -> biometric-processor OpenAPI contract")
class BiometricProcessorContractTest {

    private static JsonNode spec;
    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** Fields the adapter sends that the processor's schema does not declare (it ignores them). */
    private static final Map<String, Set<String>> KNOWN_EXTRA_REQUEST_FIELDS = Map.of(
            "POST /api/v1/search", Set.of("client_embedding", "client_embeddings"),
            "POST /api/v1/voice/verify-embedding", Set.of("tenant_id"),
            "POST /api/v1/voice/enroll-embedding", Set.of("tenant_id"));

    private record Operation(
            String method,
            String path,
            Set<String> requestFields,
            Set<String> queryFields,
            Set<String> responseFields) {
    }

    private static final List<Operation> OPERATIONS = List.of(
            new Operation("GET", "/api/v1/health",
                    Set.of(), Set.of(),
                    Set.of("status", "version", "model", "detector")),
            new Operation("POST", "/api/v1/enroll",
                    Set.of("file", "user_id", "tenant_id", "client_embedding", "client_embeddings", "optimize"),
                    Set.of(),
                    Set.of("success", "message", "quality_score", "liveness_score")),
            new Operation("POST", "/api/v1/enroll/multi",
                    Set.of("user_id", "files", "tenant_id", "client_embedding", "client_embeddings", "optimize"),
                    Set.of(),
                    Set.of("success", "message")),
            new Operation("POST", "/api/v1/verify",
                    Set.of("file", "user_id", "tenant_id", "client_embedding", "client_embeddings"),
                    Set.of(),
                    Set.of("verified", "confidence", "distance", "threshold", "message", "liveness")),
            new Operation("POST", "/api/v1/verify-embedding",
                    Set.of("user_id", "embedding", "tenant_id"),
                    Set.of(),
                    Set.of("verified", "confidence", "distance", "threshold", "message")),
            new Operation("POST", "/api/v1/enroll-embedding",
                    Set.of("user_id", "embedding", "tenant_id"),
                    Set.of(),
                    Set.of("success", "message", "quality_score", "liveness_score")),
            new Operation("POST", "/api/v1/voice/enroll",
                    Set.of("user_id", "voice_data", "optimize"),
                    Set.of(),
                    Set.of("success", "message", "quality_score")),
            new Operation("POST", "/api/v1/voice/verify",
                    Set.of("user_id", "voice_data"),
                    Set.of(),
                    Set.of("success", "verified", "confidence", "message")),
            new Operation("POST", "/api/v1/voice/verify-embedding",
                    Set.of("user_id", "embedding", "tenant_id"),
                    Set.of(),
                    Set.of("success", "verified", "confidence", "message")),
            new Operation("POST", "/api/v1/voice/enroll-embedding",
                    Set.of("user_id", "embedding", "tenant_id", "optimize"),
                    Set.of(),
                    Set.of("success", "message")),
            new Operation("DELETE", "/api/v1/enroll/{user_id}",
                    Set.of("user_id"), Set.of(), Set.of()),
            new Operation("DELETE", "/api/v1/voice/{user_id}",
                    Set.of("user_id"), Set.of(), Set.of("success", "message")),
            new Operation("POST", "/api/v1/search",
                    Set.of("file", "tenant_id", "client_embedding", "client_embeddings"),
                    Set.of(),
                    Set.of("found", "matches", "best_match", "threshold", "message")),
            new Operation("GET", "/api/v1/voice/{user_id}/exists",
                    Set.of("user_id"), Set.of(), Set.of("user_id", "exists")),
            new Operation("GET", "/api/v1/face/{user_id}/exists",
                    Set.of("user_id"), Set.of("tenant_id"), Set.of("user_id", "exists")),
            new Operation("GET", "/api/v1/embeddings/export",
                    Set.of(), Set.of("tenant_id", "include_metadata"), Set.of()),
            new Operation("POST", "/api/v1/voice/search",
                    Set.of("voice_data"), Set.of(), Set.of()),
            new Operation("POST", "/api/v1/nfc/verify-authenticity",
                    Set.of("sod_b64", "data_groups"), Set.of(),
                    Set.of("is_authentic", "reason", "reason_code")),
            new Operation("POST", "/api/v1/liveness/generate-puzzle",
                    Set.of("user_id", "difficulty"), Set.of(),
                    Set.of("puzzle_id", "steps", "timeout_seconds", "expires_at")),
            new Operation("POST", "/api/v1/liveness/verify",
                    Set.of("puzzle_id", "results", "spot_frames"), Set.of(),
                    Set.of("success", "liveness_confirmed", "steps_completed", "total_steps")),
            new Operation("POST", "/api/v1/liveness/verify-challenge",
                    Set.of("action", "metrics", "start_timestamp_ms", "end_timestamp_ms",
                            "confidence", "tenant_id", "user_id"),
                    Set.of(),
                    Set.of("verified", "action", "duration_seconds", "reason_code", "message")),
            new Operation("POST", "/api/v1/liveness/puzzle-session",
                    Set.of("tenant_id", "user_id", "allowed_challenge_types", "count",
                            "difficulty", "require_identity_binding"),
                    Set.of(),
                    Set.of("session_id", "challenges", "trace_contract")),
            new Operation("POST", "/api/v1/liveness/puzzle-session/{session_id}/challenge",
                    Set.of("action", "metrics", "start_timestamp_ms", "end_timestamp_ms", "confidence"),
                    Set.of(),
                    Set.of("verified", "action", "reason_code")),
            new Operation("POST", "/api/v1/liveness/puzzle-session/{session_id}/verdict",
                    Set.of("user_id", "tenant_id", "require_identity_binding",
                            "binding_frame", "include_trace_digest"),
                    Set.of(),
                    Set.of("verified", "binding_checked", "trace_digest"))
    );

    @BeforeAll
    static void loadSpec() throws Exception {
        try (InputStream in = BiometricProcessorContractTest.class.getResourceAsStream(
                "/contracts/biometric-processor-openapi.json")) {
            assertThat(in).as("contract snapshot resource").isNotNull();
            spec = MAPPER.readTree(in);
        }
    }

    @Test
    void snapshot_IsAValidOpenApiDocument() {
        assertThat(spec.path("openapi").asText()).startsWith("3.");
        assertThat(spec.path("paths").size()).isGreaterThan(0);
    }

    @Test
    void everyCalledEndpoint_ExistsInSnapshot() {
        for (Operation op : OPERATIONS) {
            JsonNode pathNode = spec.path("paths").path(op.path());
            assertThat(pathNode.isMissingNode())
                    .as("endpoint %s %s must exist in the snapshot", op.method(), op.path())
                    .isFalse();
            assertThat(pathNode.path(op.method().toLowerCase()).isMissingNode())
                    .as("method %s %s must exist in the snapshot", op.method(), op.path())
                    .isFalse();
        }
    }

    @Test
    void everyRequestField_IsDeclaredInSnapshot() {
        for (Operation op : OPERATIONS) {
            JsonNode operation = operationNode(op);
            Set<String> extras = KNOWN_EXTRA_REQUEST_FIELDS.getOrDefault(
                    op.method() + " " + op.path(), Set.of());

            JsonNode requestSchema = requestSchema(operation);
            if (requestSchema != null) {
                Set<String> declared = fieldNames(requestSchema.path("properties"));
                for (String field : op.requestFields()) {
                    assertThat(declared.contains(field) || extras.contains(field))
                            .as("%s %s sends undeclared request field '%s' (declared: %s)",
                                    op.method(), op.path(), field, declared)
                            .isTrue();
                }
                for (JsonNode required : requestSchema.path("required")) {
                    assertThat(op.requestFields().contains(required.asText()))
                            .as("%s %s omits required request field '%s'",
                                    op.method(), op.path(), required.asText())
                            .isTrue();
                }
            }

            if (!op.queryFields().isEmpty()) {
                Set<String> declaredQuery = queryParameterNames(operation);
                for (String field : op.queryFields()) {
                    assertThat(declaredQuery.contains(field))
                            .as("%s %s sends undeclared query parameter '%s' (declared: %s)",
                                    op.method(), op.path(), field, declaredQuery)
                            .isTrue();
                }
            }
        }
    }

    @Test
    void everyResponseField_IsDeclaredInSnapshot() {
        for (Operation op : OPERATIONS) {
            JsonNode operation = operationNode(op);
            JsonNode responseSchema = successResponseSchema(operation);
            if (responseSchema == null) {
                continue;
            }
            JsonNode properties = responseSchema.path("properties");
            if (properties.isMissingNode() || properties.isEmpty()) {
                continue; // open object (e.g. /embeddings/export)
            }
            Set<String> declared = fieldNames(properties);
            for (String field : op.responseFields()) {
                assertThat(declared)
                        .as("%s %s relies on response field '%s' missing from snapshot (declared: %s)",
                                op.method(), op.path(), field, declared)
                        .contains(field);
            }
        }
    }

    private static JsonNode operationNode(Operation op) {
        return spec.path("paths").path(op.path()).path(op.method().toLowerCase());
    }

    private static JsonNode requestSchema(JsonNode operation) {
        JsonNode content = operation.path("requestBody").path("content");
        if (content.isMissingNode() || content.isEmpty()) {
            return null;
        }
        JsonNode media = content.has("application/json") ? content.get("application/json")
                : content.has("multipart/form-data") ? content.get("multipart/form-data")
                : content.elements().next();
        return resolveSchema(media.path("schema"));
    }

    private static JsonNode successResponseSchema(JsonNode operation) {
        JsonNode content = operation.path("responses").path("200").path("content");
        if (content.isMissingNode() || content.isEmpty()) {
            return null;
        }
        JsonNode media = content.has("application/json") ? content.get("application/json")
                : content.elements().next();
        return resolveSchema(media.path("schema"));
    }

    private static JsonNode resolveSchema(JsonNode schema) {
        if (schema.has("$ref")) {
            String ref = schema.get("$ref").asText();
            String name = ref.substring(ref.lastIndexOf('/') + 1);
            return spec.path("components").path("schemas").path(name);
        }
        return schema;
    }

    private static Set<String> fieldNames(JsonNode properties) {
        Set<String> names = new java.util.LinkedHashSet<>();
        properties.fieldNames().forEachRemaining(names::add);
        return names;
    }

    private static Set<String> queryParameterNames(JsonNode operation) {
        Set<String> names = new java.util.LinkedHashSet<>();
        for (JsonNode parameter : operation.path("parameters")) {
            if ("query".equals(parameter.path("in").asText())) {
                names.add(parameter.path("name").asText());
            }
        }
        return names;
    }
}
