package com.fivucsas.identity.infrastructure.adapter;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.web.client.RestClient;
import org.springframework.web.multipart.MultipartFile;

import com.fivucsas.identity.application.port.output.BiometricServicePort;
import com.fivucsas.identity.testsupport.ProcessorStub;

import java.io.InputStream;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Contract test between {@link BiometricServiceAdapter} and the committed
 * biometric-processor OpenAPI snapshot
 * ({@code src/test/resources/contracts/biometric-processor-openapi.json}).
 *
 * <p>The real adapter is driven, method by method, against a loopback server. What it
 * put on the wire (HTTP method, path, query and body fields) must be exactly the
 * {@link #OPERATIONS} below, and every one of those must exist in the snapshot. A wrong
 * path in the adapter therefore fails here. The snapshot is refreshed by hand from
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
                    Set.of("verified", "confidence", "distance", "threshold", "message")),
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

    private static final UUID USER_ID = UUID.fromString("11111111-2222-3333-4444-555555555555");
    private static final UUID TENANT_ID = UUID.fromString("99999999-8888-7777-6666-555555555555");
    private static final String PUZZLE_SESSION = "puzzle-session-token";
    private static final Pattern MULTIPART_NAME = Pattern.compile("form-data; name=\"([^\"]+)\"");

    /** What the adapter put on the wire for one operation, over all calls that used it. */
    private record Observed(Set<String> bodyFields, Set<String> queryFields) {
    }

    private static final Map<String, Observed> OBSERVED = new TreeMap<>();
    private static final Set<String> CALLED_PORT_METHODS = new TreeSet<>();

    @BeforeAll
    static void driveTheRealAdapter() throws Exception {
        try (ProcessorStub processor = new ProcessorStub()) {
            BiometricServiceAdapter adapter =
                    new BiometricServiceAdapter(RestClient.builder(), processor.baseUrl(), "", 1000, 8000);
            callEveryPortMethod(recordingCalls(adapter));
            for (ProcessorStub.Request request : processor.requests()) {
                Observed observed = OBSERVED.computeIfAbsent(
                        request.method() + " " + template(request.path()),
                        key -> new Observed(new TreeSet<>(), new TreeSet<>()));
                observed.bodyFields().addAll(bodyFields(request));
                observed.queryFields().addAll(queryFields(request));
            }
        }
    }

    private static void callEveryPortMethod(BiometricServicePort port) {
        MultipartFile picture = new MockMultipartFile("file", "face.jpg", "image/jpeg", new byte[]{1, 2, 3});
        List<MultipartFile> pictures = List.of(picture, picture);
        String tenant = TENANT_ID.toString();
        List<Double> face = Collections.nCopies(512, 0.1);
        List<Double> voice = Collections.nCopies(256, 0.1);
        Map<String, Object> challenge = Map.of("action", "BLINK", "metrics", Map.of(), "start_timestamp_ms", 1,
                "end_timestamp_ms", 2, "confidence", 0.9);
        Map<String, Object> ownedChallenge = new TreeMap<>(challenge);
        ownedChallenge.putAll(Map.of("tenant_id", tenant, "user_id", USER_ID.toString()));

        port.checkHealth();
        port.enrollFace(USER_ID, picture, tenant, "[]", "[[]]");
        port.enrollFace(USER_ID, picture, tenant, "[]", "[[]]", true);
        port.enrollFaceMulti(USER_ID, pictures, tenant, "[]", "[[]]");
        port.enrollFaceMulti(USER_ID, pictures, tenant, "[]", "[[]]", true);
        port.verifyFace(USER_ID, picture);
        port.verifyFace(USER_ID, picture, tenant, "[]", "[[]]");
        port.searchFace(picture);
        port.searchFace(picture, tenant, "[]", "[[]]");
        port.verifyEmbedding(tenant, USER_ID, face);
        port.enrollEmbedding(tenant, USER_ID, face);
        port.enrollVoice(USER_ID, "UklGRg==");
        port.enrollVoice(USER_ID, "UklGRg==", true);
        port.verifyVoice(USER_ID, "UklGRg==");
        port.checkOwnVoice(USER_ID, "UklGRg==");
        port.searchVoice("UklGRg==");
        port.verifyVoiceEmbedding(tenant, USER_ID, voice);
        port.enrollVoiceEmbedding(tenant, USER_ID, voice, true);
        port.deleteFace(USER_ID);
        port.deleteVoice(USER_ID);
        port.hasEnrollment(USER_ID, tenant);
        port.voiceEnrollmentExists(USER_ID);
        port.faceEnrollmentExists(USER_ID, tenant);
        port.verifyNfcChipAuthenticity("c29k", Map.of("dg1", "ZGcx"));
        port.generateLivenessPuzzle(USER_ID.toString(), "standard");
        port.verifyLivenessPuzzle("puzzle-1", pictures);
        port.verifyPuzzleChallenge(ownedChallenge);
        port.createPuzzleSession(TENANT_ID, USER_ID, List.of("BLINK"), 1, "standard");
        port.createPuzzleSession(TENANT_ID, USER_ID, List.of("BLINK"), 1, "standard", true);
        port.submitPuzzleChallenge(PUZZLE_SESSION, challenge);
        port.getPuzzleVerdict(PUZZLE_SESSION, USER_ID, TENANT_ID);
        port.getPuzzleVerdictWithBinding(PUZZLE_SESSION, USER_ID, TENANT_ID, Map.of("frame", 1));
        port.getPuzzleVerdictWithAttestedBinding(PUZZLE_SESSION, USER_ID, TENANT_ID, Map.of("frame", 1));
    }

    private static BiometricServicePort recordingCalls(BiometricServicePort adapter) {
        return (BiometricServicePort) Proxy.newProxyInstance(BiometricServicePort.class.getClassLoader(),
                new Class<?>[]{BiometricServicePort.class}, (proxy, method, args) -> {
                    CALLED_PORT_METHODS.add(signature(method));
                    return method.invoke(adapter, args);
                });
    }

    private static String signature(Method method) {
        return method.getName() + List.of(method.getParameterTypes());
    }

    private static String template(String path) {
        return path.replaceFirst("/(enroll|voice|face)/" + USER_ID, "/$1/{user_id}")
                .replace("/" + PUZZLE_SESSION, "/{session_id}");
    }

    private static Set<String> bodyFields(ProcessorStub.Request request) throws Exception {
        if (request.body().isEmpty()) {
            return Set.of();
        }
        if (request.contentType().startsWith("application/json")) {
            return fieldNames(MAPPER.readTree(request.body()));
        }
        Set<String> names = new TreeSet<>();
        Matcher matcher = MULTIPART_NAME.matcher(request.body());
        while (matcher.find()) {
            names.add(matcher.group(1));
        }
        return names;
    }

    private static Set<String> queryFields(ProcessorStub.Request request) {
        Set<String> names = new TreeSet<>();
        if (request.query() != null) {
            for (String pair : request.query().split("&")) {
                names.add(pair.substring(0, pair.indexOf('=')));
            }
        }
        return names;
    }

    @Test
    void everyPortMethod_IsDriven() {
        Set<String> declared = new TreeSet<>();
        for (Method method : BiometricServicePort.class.getDeclaredMethods()) {
            if (Modifier.isPublic(method.getModifiers()) && !Modifier.isStatic(method.getModifiers())) {
                declared.add(signature(method));
            }
        }
        assertThat(CALLED_PORT_METHODS).isEqualTo(declared);
    }

    @Test
    void whatTheAdapterSends_IsExactlyTheDeclaredOperations() {
        Map<String, Observed> declared = new TreeMap<>();
        for (Operation op : OPERATIONS) {
            Set<String> body = new TreeSet<>(op.requestFields());
            // The path variables are part of the URL, not of the body.
            if (op.method().equals("DELETE") || op.method().equals("GET")) {
                body.clear();
            }
            declared.put(op.method() + " " + op.path(), new Observed(body, new TreeSet<>(op.queryFields())));
        }
        assertThat(OBSERVED).isEqualTo(declared);
    }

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
            assertThat(pathNode.path(op.method().toLowerCase(Locale.ROOT)).isMissingNode())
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
        return spec.path("paths").path(op.path()).path(op.method().toLowerCase(Locale.ROOT));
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
