package com.fivucsas.identity.integration;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fivucsas.identity.application.port.output.BiometricServicePort;
import com.fivucsas.identity.domain.model.auth.AuthMethodType;
import com.fivucsas.identity.domain.model.auth.EnrollmentStatus;
import com.fivucsas.identity.domain.model.auth.OperationType;
import com.fivucsas.identity.domain.model.auth.StepType;
import com.fivucsas.identity.entity.AuthFlow;
import com.fivucsas.identity.entity.AuthFlowStep;
import com.fivucsas.identity.entity.AuthMethod;
import com.fivucsas.identity.entity.OAuth2Client;
import com.fivucsas.identity.entity.Tenant;
import com.fivucsas.identity.entity.TenantStatus;
import com.fivucsas.identity.entity.User;
import com.fivucsas.identity.entity.UserEnrollment;
import com.fivucsas.identity.entity.UserStatus;
import com.fivucsas.identity.repository.AuthFlowRepository;
import com.fivucsas.identity.repository.AuthMethodRepository;
import com.fivucsas.identity.repository.JpaTenantRepository;
import com.fivucsas.identity.repository.OAuth2ClientRepository;
import com.fivucsas.identity.repository.UserEnrollmentRepository;
import com.fivucsas.identity.repository.UserRepository;
import com.fivucsas.identity.security.RateLimitService;
import jakarta.persistence.EntityManagerFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import javax.sql.DataSource;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

/**
 * Regression test for identity-core-api #285: concurrent logins starved the Hikari
 * pool because a login held one pooled connection (its own transaction, plus the
 * request-bound EntityManager of open-in-view) while REQUIRES_NEW audit and
 * enrollment-health writes asked for a second one, and the biometric existence
 * probe (an HTTP call) ran while those connections were held.
 *
 * <p>The pool is shrunk to {@value #POOL_SIZE} connections and more requests than
 * that are fired at the same moment through the real HTTP stack. A request that needs
 * two connections at once deadlocks against its neighbours until Hikari's
 * connection timeout breaks the cycle, so the request fails. With the fix every
 * request needs at most one connection at a time and all of them succeed.</p>
 *
 * <p>Covered entry points: {@code /auth/login} (password only, PASSWORD then FACE),
 * {@code /auth/mfa/step} (a FACE embedding step that completes the flow, advances it,
 * or fails; the biometric-processor is mocked), {@code /auth/login/begin}, and the
 * tenant-mismatch refusal of {@code /auth/login/preflight} and {@code /auth/login/begin}.</p>
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Testcontainers
@EnabledIfEnvironmentVariable(named = "RUN_INTEGRATION", matches = "true")
@ActiveProfiles("integration")
@DisplayName("Login connection-pool starvation regression (#285)")
class LoginConnectionPoolIT {

    private static final int POOL_SIZE = 2;
    private static final int CONCURRENT_LOGINS = 3 * POOL_SIZE;
    private static final int EMBEDDING_SIZE = 512;
    private static final String PASSWORD = "Password123!";
    private static final String LOOPBACK_IP = "127.0.0.1";

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("fivucsas_pool_test").withUsername("test").withPassword("test");

    @DynamicPropertySource
    static void configureProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("spring.datasource.driver-class-name", () -> "org.postgresql.Driver");
        registry.add("spring.datasource.hikari.maximum-pool-size", () -> String.valueOf(POOL_SIZE));
        registry.add("spring.datasource.hikari.minimum-idle", () -> String.valueOf(POOL_SIZE));
        // Long enough for queued logins to wait their turn behind BCrypt on a slow
        // runner; a deadlocked login still fails because nobody ever releases.
        registry.add("spring.datasource.hikari.connection-timeout", () -> "10000");
        // The FACE step verifies a client-side embedding (answered by the bio mock), and
        // /auth/login/begin opens a real session only under the config-driven engine.
        registry.add("app.auth.client-side-embedding", () -> "true");
        registry.add("app.auth.config-driven-login", () -> "true");
    }

    @LocalServerPort private int port;

    @Autowired private UserRepository userRepository;
    @Autowired private JpaTenantRepository tenantRepository;
    @Autowired private AuthFlowRepository authFlowRepository;
    @Autowired private AuthMethodRepository authMethodRepository;
    @Autowired private UserEnrollmentRepository userEnrollmentRepository;
    @Autowired private OAuth2ClientRepository oAuth2ClientRepository;
    @Autowired private PasswordEncoder passwordEncoder;
    @Autowired private RateLimitService rateLimitService;
    @Autowired private EntityManagerFactory entityManagerFactory;
    @Autowired private DataSource dataSource;
    @Autowired private JdbcTemplate jdbcTemplate;
    @Autowired private ObjectMapper objectMapper;

    @MockitoBean private BiometricServicePort biometricServicePort;

    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5)).build();

    @BeforeEach
    void resetRateLimits() {
        rateLimitService.resetRateLimit(LOOPBACK_IP, RateLimitService.RateLimitType.LOGIN);
        rateLimitService.resetRateLimit(LOOPBACK_IP, RateLimitService.RateLimitType.MFA_STEP);
    }

    @Test
    @DisplayName("execute_WhenMoreConcurrentPasswordLoginsThanPoolConnections_ShouldAllSucceed")
    void execute_WhenMoreConcurrentPasswordLoginsThanPoolConnections_ShouldAllSucceed() throws Exception {
        Tenant tenant = tenant("PoolPwd");
        List<String> emails = users(tenant, "pwd", CONCURRENT_LOGINS);

        List<HttpResponse<String>> responses = concurrently(emails, this::login);

        assertThat(responses).allSatisfy(response -> {
            assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
            assertThat(json(response).path("accessToken").asText()).isNotBlank();
        });
    }

    @Test
    @DisplayName("execute_WhenMoreConcurrentFaceFlowLoginsThanPoolConnections_ShouldAllReachMfaStep")
    void execute_WhenMoreConcurrentFaceFlowLoginsThanPoolConnections_ShouldAllReachMfaStep() throws Exception {
        when(biometricServicePort.faceEnrollmentExists(any(), anyString())).thenReturn(Boolean.TRUE);
        Tenant tenant = tenant("PoolFace");
        loginFlow(tenant, step(AuthMethodType.PASSWORD, true), step(AuthMethodType.FACE, true));
        List<String> emails = users(tenant, "face", CONCURRENT_LOGINS);

        List<HttpResponse<String>> responses = concurrently(emails, this::login);

        assertThat(responses).allSatisfy(response -> {
            assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
            assertThat(json(response).path("mfaRequired").asBoolean()).isTrue();
        });
    }

    @Test
    @DisplayName("execute_WhenFaceEnrollmentIsProbed_ShouldHoldNoDatabaseConnectionDuringTheHttpCall")
    void execute_WhenFaceEnrollmentIsProbed_ShouldHoldNoDatabaseConnectionDuringTheHttpCall() throws Exception {
        List<String> heldDuringProbe = new CopyOnWriteArrayList<>();
        when(biometricServicePort.faceEnrollmentExists(any(), anyString())).thenAnswer(invocation -> {
            heldDuringProbe.addAll(resourcesBoundToThisThread("enrollment probe"));
            return Boolean.TRUE;
        });
        Tenant tenant = tenant("ProbeFace");
        loginFlow(tenant, step(AuthMethodType.PASSWORD, true), step(AuthMethodType.FACE, true));
        String email = users(tenant, "probe", 1).get(0);

        HttpResponse<String> response = login(email);

        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        assertThat(heldDuringProbe).as("resources bound to the login thread during the bio probe").isEmpty();
    }

    @Test
    @DisplayName("verifyMfaStep_WhenMoreConcurrentFinalFaceStepsThanPoolConnections_ShouldAllAuthenticate")
    void verifyMfaStep_WhenMoreConcurrentFinalFaceStepsThanPoolConnections_ShouldAllAuthenticate() throws Exception {
        bioAnswersFaceEnrolledAndVerified(true);
        Tenant tenant = tenant("PoolMfaFinal");
        loginFlow(tenant, step(AuthMethodType.PASSWORD, true), step(AuthMethodType.FACE, true));
        List<String> sessionTokens = mfaSessionTokens(users(tenant, "mfa-final", CONCURRENT_LOGINS));

        List<HttpResponse<String>> responses = concurrently(sessionTokens, this::faceStep);

        assertThat(responses).allSatisfy(response -> {
            assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
            assertThat(json(response).path("status").asText()).as(response.body()).isEqualTo("AUTHENTICATED");
            assertThat(json(response).path("accessToken").asText()).isNotBlank();
        });
    }

    @Test
    @DisplayName("verifyMfaStep_WhenMoreConcurrentMidFlowFaceStepsThanPoolConnections_ShouldAllAdvance")
    void verifyMfaStep_WhenMoreConcurrentMidFlowFaceStepsThanPoolConnections_ShouldAllAdvance() throws Exception {
        bioAnswersFaceEnrolledAndVerified(true);
        Tenant tenant = tenant("PoolMfaMid");
        loginFlow(tenant, step(AuthMethodType.PASSWORD, true), step(AuthMethodType.FACE, true),
                step(AuthMethodType.EMAIL_OTP, false));
        List<String> sessionTokens = mfaSessionTokens(users(tenant, "mfa-mid", CONCURRENT_LOGINS));

        List<HttpResponse<String>> responses = concurrently(sessionTokens, this::faceStep);

        assertThat(responses).allSatisfy(response -> {
            assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
            assertThat(json(response).path("status").asText()).as(response.body()).isEqualTo("STEP_COMPLETED");
            assertThat(json(response).path("currentStep").asInt()).isEqualTo(3);
        });
    }

    @Test
    @DisplayName("verifyMfaStep_WhenMoreConcurrentFailedFaceStepsThanPoolConnections_ShouldKeepEveryStrikeAndAuditRow")
    void verifyMfaStep_WhenMoreConcurrentFailedFaceStepsThanPoolConnections_ShouldKeepEveryStrikeAndAuditRow()
            throws Exception {
        bioAnswersFaceEnrolledAndVerified(false);
        Tenant tenant = tenant("PoolMfaFail");
        loginFlow(tenant, step(AuthMethodType.PASSWORD, true), step(AuthMethodType.FACE, true));
        List<String> emails = users(tenant, "mfa-fail", CONCURRENT_LOGINS);
        List<String> sessionTokens = mfaSessionTokens(emails);

        List<HttpResponse<String>> responses = concurrently(sessionTokens, this::faceStep);

        assertThat(responses).allSatisfy(response -> {
            assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
            assertThat(json(response).path("status").asText()).as(response.body()).isEqualTo("FAILED");
        });
        for (String email : emails) {
            User user = userRepository.findByEmail(email).orElseThrow();
            // V90: the legacy users.failed_login_attempts column is no longer derived
            // from factor failures (origin/main never increments it anywhere; the
            // guard only honours an administrative lock there). Failed MFA factors
            // are counted per (user, method) in login_factor_attempts.
            assertThat(jdbcTemplate.queryForObject(
                    "select failed_attempts from login_factor_attempts "
                            + "where user_id = ? and auth_method = 'FACE'",
                    Integer.class, user.getId())).as("FACE strikes of " + email).isEqualTo(1);
            assertThat(jdbcTemplate.queryForObject(
                    "select count(*) from audit_logs where action = 'MFA_STEP_FAILED' and user_id = ?",
                    Integer.class, user.getId())).as("MFA_STEP_FAILED rows of " + email).isEqualTo(1);
        }
    }

    @Test
    @DisplayName("verifyMfaStep_WhenFaceIsVerifiedAndTheNextStepProbed_ShouldHoldNoDatabaseConnectionDuringTheHttpCalls")
    void verifyMfaStep_WhenFaceIsVerifiedAndTheNextStepProbed_ShouldHoldNoDatabaseConnectionDuringTheHttpCalls()
            throws Exception {
        when(biometricServicePort.faceEnrollmentExists(any(), anyString())).thenReturn(Boolean.TRUE);
        Tenant tenant = tenant("ProbeMfa");
        loginFlow(tenant, step(AuthMethodType.PASSWORD, true), step(AuthMethodType.FACE, true),
                step(AuthMethodType.EMAIL_OTP, false));
        String sessionToken = mfaSessionTokens(users(tenant, "probe-mfa", 1)).get(0);
        List<String> heldDuringBioCalls = new CopyOnWriteArrayList<>();
        when(biometricServicePort.faceEnrollmentExists(any(), anyString())).thenAnswer(invocation -> {
            heldDuringBioCalls.addAll(resourcesBoundToThisThread("enrollment probe"));
            return Boolean.TRUE;
        });
        when(biometricServicePort.verifyEmbedding(anyString(), any(), anyList())).thenAnswer(invocation -> {
            heldDuringBioCalls.addAll(resourcesBoundToThisThread("embedding verify"));
            return Map.of("verified", true);
        });

        HttpResponse<String> response = faceStep(sessionToken);

        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        assertThat(json(response).path("status").asText()).as(response.body()).isEqualTo("STEP_COMPLETED");
        assertThat(heldDuringBioCalls).as("resources bound to the MFA-step thread during bio calls").isEmpty();
    }

    @Test
    @DisplayName("beginIdentifierLogin_WhenMoreConcurrentBeginsThanPoolConnections_ShouldAllOpenAnMfaSession")
    void beginIdentifierLogin_WhenMoreConcurrentBeginsThanPoolConnections_ShouldAllOpenAnMfaSession() throws Exception {
        when(biometricServicePort.faceEnrollmentExists(any(), anyString())).thenReturn(Boolean.TRUE);
        Tenant tenant = tenant("PoolBegin");
        loginFlow(tenant, step(AuthMethodType.FACE, true));
        List<String> emails = users(tenant, "begin", CONCURRENT_LOGINS);

        List<HttpResponse<String>> responses = concurrently(emails, email -> begin(email, null));

        assertThat(responses).allSatisfy(response -> {
            assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
            assertThat(json(response).path("mfaRequired").asBoolean()).isTrue();
        });
        for (HttpResponse<String> response : responses) {
            String token = json(response).path("mfaSessionToken").asText();
            assertThat(jdbcTemplate.queryForObject(
                    "select count(*) from mfa_sessions where session_token = ?", Integer.class, token))
                    .as("a persisted MFA session (not a decoy) for " + response.body()).isEqualTo(1);
        }
    }

    @Test
    @DisplayName("preflightAndBegin_WhenMoreConcurrentTenantMismatchesThanPoolConnections_ShouldAllRefuseAndAudit")
    void preflightAndBegin_WhenMoreConcurrentTenantMismatchesThanPoolConnections_ShouldAllRefuseAndAudit()
            throws Exception {
        Tenant home = tenant("PoolHome");
        String clientId = tenantBoundClient(tenant("PoolOther"));
        List<String> emails = users(home, "mismatch", CONCURRENT_LOGINS);

        // The LOGIN bucket allows 10 per window; reset between the two phases so
        // each phase (6 requests) is measured on its own, never raising the limit.
        rateLimitService.resetRateLimit(LOOPBACK_IP, RateLimitService.RateLimitType.LOGIN);
        List<HttpResponse<String>> preflights = concurrently(emails, email -> preflight(email, clientId));
        rateLimitService.resetRateLimit(LOOPBACK_IP, RateLimitService.RateLimitType.LOGIN);
        List<HttpResponse<String>> begins = concurrently(emails, email -> begin(email, clientId));

        assertThat(preflights).allSatisfy(response ->
                assertThat(response.statusCode()).as(response.body()).isEqualTo(403));
        assertThat(begins).allSatisfy(response ->
                assertThat(response.statusCode()).as(response.body()).isEqualTo(403));
        assertThat(jdbcTemplate.queryForObject(
                "select count(*) from audit_logs where action = 'FAILED_LOGIN_ATTEMPT' and metadata::text like ?",
                Integer.class, "%" + clientId + "%"))
                .as("one durable tenant-mismatch audit row per refused request")
                .isEqualTo(2 * CONCURRENT_LOGINS);
    }

    @Test
    @DisplayName("verifyMfaStep_WhenTwentyParallelWrongTriesOnOneSession_ShouldCapProviderCallsAtTheLimitAndLock")
    void verifyMfaStep_WhenTwentyParallelWrongTriesOnOneSession_ShouldCapProviderCallsAtTheLimitAndLock()
            throws Exception {
        // Isolate this test's buckets: it fires 20 MFA-step requests on the shared
        // loopback address; never leave a full bucket behind for the next test.
        rateLimitService.resetRateLimit(LOOPBACK_IP, RateLimitService.RateLimitType.LOGIN);
        rateLimitService.resetRateLimit(LOOPBACK_IP, RateLimitService.RateLimitType.MFA_STEP);
        AtomicInteger providerCalls = new AtomicInteger();
        when(biometricServicePort.faceEnrollmentExists(any(), anyString())).thenReturn(Boolean.TRUE);
        when(biometricServicePort.verifyEmbedding(anyString(), any(), anyList())).thenAnswer(invocation -> {
            providerCalls.incrementAndGet();
            // Slow enough that the parallel requests overlap while the remote call runs.
            Thread.sleep(150);
            return Map.of("verified", false);
        });
        Tenant tenant = tenant("PoolMfaLock");
        loginFlow(tenant, step(AuthMethodType.PASSWORD, true), step(AuthMethodType.FACE, true));
        List<String> emails = users(tenant, "mfa-lock", 1);
        String sessionToken = mfaSessionTokens(emails).get(0);
        List<String> attempts = java.util.Collections.nCopies(20, sessionToken);

        List<HttpResponse<String>> responses = concurrently(attempts, this::faceStep);

        assertThat(providerCalls.get())
                .as("at most MAX_FAILED_ATTEMPTS wrong tries may reach the biometric provider")
                .isLessThanOrEqualTo(5);
        assertThat(responses).allSatisfy(response -> {
            int status = response.statusCode();
            assertThat(status == 200 || status == 423).as(response.body()).isTrue();
            if (status == 200) {
                assertThat(json(response).path("status").asText()).as(response.body()).isEqualTo("FAILED");
            }
        });
        User user = userRepository.findByEmail(emails.get(0)).orElseThrow();
        Map<String, Object> row = jdbcTemplate.queryForMap(
                "select failed_attempts, locked_until from login_factor_attempts "
                        + "where user_id = ? and auth_method = 'FACE'", user.getId());
        assertThat(((Number) row.get("failed_attempts")).intValue()).isEqualTo(5);
        assertThat(row.get("locked_until")).as("the factor is locked right afterwards").isNotNull();
        HttpResponse<String> afterLock = faceStep(sessionToken);
        assertThat(afterLock.statusCode()).as(afterLock.body()).isEqualTo(423);
        assertThat(providerCalls.get()).isLessThanOrEqualTo(5);
        rateLimitService.resetRateLimit(LOOPBACK_IP, RateLimitService.RateLimitType.MFA_STEP);
        rateLimitService.resetRateLimit(LOOPBACK_IP, RateLimitService.RateLimitType.LOGIN);
    }

    @Test
    @DisplayName("execute_WhenTenParallelWrongPasswordsForOneAccount_ShouldStopAtTheLimitAndLock")
    void execute_WhenTenParallelWrongPasswordsForOneAccount_ShouldStopAtTheLimitAndLock() throws Exception {
        // Ten is what the LOGIN bucket allows one address per window; the lock is per account.
        Tenant tenant = tenant("PoolPwdLock");
        String email = users(tenant, "pwd-lock", 1).get(0);
        List<String> guesses = java.util.stream.IntStream.range(0, 10).mapToObj(i -> "Wrong-Guess-" + i).toList();

        List<HttpResponse<String>> responses = concurrently(guesses,
                guess -> post("/login", Map.of("email", email, "password", guess)));

        // Four wrong passwords, the fifth locks; the other five are refused before the comparison.
        assertThat(responses).extracting(HttpResponse::statusCode)
                .containsExactlyInAnyOrder(401, 401, 401, 401, 423, 423, 423, 423, 423, 423);
        User user = userRepository.findByEmail(email).orElseThrow();
        Map<String, Object> row = jdbcTemplate.queryForMap(
                "select failed_attempts, locked_until from login_factor_attempts "
                        + "where user_id = ? and auth_method = 'PASSWORD'", user.getId());
        assertThat(((Number) row.get("failed_attempts")).intValue()).as("passwords compared").isEqualTo(5);
        assertThat(row.get("locked_until")).isNotNull();
        rateLimitService.resetRateLimit(LOOPBACK_IP, RateLimitService.RateLimitType.LOGIN);
        assertThat(login(email).statusCode()).as("the right password is refused while locked").isEqualTo(423);
    }

    @FunctionalInterface
    private interface Request {
        HttpResponse<String> send(String argument) throws Exception;
    }

    /** Fires one request per argument at the same moment and waits for all of them. */
    private List<HttpResponse<String>> concurrently(List<String> arguments, Request request) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(arguments.size());
        try {
            CountDownLatch start = new CountDownLatch(1);
            List<Future<HttpResponse<String>>> futures = new ArrayList<>();
            for (String argument : arguments) {
                Callable<HttpResponse<String>> call = () -> {
                    start.await();
                    return request.send(argument);
                };
                futures.add(pool.submit(call));
            }
            start.countDown();
            List<HttpResponse<String>> responses = new ArrayList<>();
            for (Future<HttpResponse<String>> future : futures) {
                responses.add(future.get(120, TimeUnit.SECONDS));
            }
            return responses;
        } finally {
            pool.shutdownNow();
        }
    }

    private HttpResponse<String> post(String path, Object body) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(
                        URI.create("http://" + LOOPBACK_IP + ":" + port + "/api/v1/auth" + path))
                .timeout(Duration.ofSeconds(90))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(objectMapper.writeValueAsString(body)))
                .build();
        return http.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> login(String email) throws Exception {
        return post("/login", Map.of("email", email, "password", PASSWORD));
    }

    private HttpResponse<String> faceStep(String sessionToken) throws Exception {
        List<Double> embedding = new ArrayList<>();
        for (int i = 0; i < EMBEDDING_SIZE; i++) {
            embedding.add(0.01 * (i % 7));
        }
        return post("/mfa/step", Map.of("sessionToken", sessionToken, "method", AuthMethodType.FACE.name(),
                "data", Map.of("embedding", embedding)));
    }

    private HttpResponse<String> begin(String email, String clientId) throws Exception {
        return post("/login/begin", clientId == null
                ? Map.of("email", email)
                : Map.of("email", email, "clientId", clientId));
    }

    private HttpResponse<String> preflight(String email, String clientId) throws Exception {
        return post("/login/preflight", Map.of("email", email, "clientId", clientId));
    }

    /** Logs every user in with the password, one after another, and returns their MFA session tokens. */
    private List<String> mfaSessionTokens(List<String> emails) throws Exception {
        List<String> tokens = new ArrayList<>();
        for (String email : emails) {
            HttpResponse<String> response = login(email);
            assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
            String token = json(response).path("mfaSessionToken").asText();
            assertThat(token).as(response.body()).isNotBlank();
            tokens.add(token);
        }
        rateLimitService.resetRateLimit(LOOPBACK_IP, RateLimitService.RateLimitType.LOGIN);
        return tokens;
    }

    private void bioAnswersFaceEnrolledAndVerified(boolean verified) {
        when(biometricServicePort.faceEnrollmentExists(any(), anyString())).thenReturn(Boolean.TRUE);
        when(biometricServicePort.verifyEmbedding(anyString(), any(), anyList()))
                .thenReturn(Map.of("verified", verified));
    }

    private List<String> resourcesBoundToThisThread(String call) {
        List<String> held = new ArrayList<>();
        if (TransactionSynchronizationManager.isActualTransactionActive()) {
            held.add(call + ": transaction");
        }
        if (TransactionSynchronizationManager.hasResource(entityManagerFactory)) {
            held.add(call + ": entity manager");
        }
        if (TransactionSynchronizationManager.hasResource(dataSource)) {
            held.add(call + ": jdbc connection");
        }
        return held;
    }

    private JsonNode json(HttpResponse<String> response) {
        try {
            return objectMapper.readTree(response.body());
        } catch (Exception e) {
            throw new AssertionError("Response is not JSON: " + response.body(), e);
        }
    }

    private Tenant tenant(String name) {
        return tenantRepository.save(Tenant.builder()
                .name(name + "-" + UUID.randomUUID())
                .slug(name.toLowerCase(java.util.Locale.ROOT) + "-" + UUID.randomUUID())
                .contactEmail("ops@" + name.toLowerCase(java.util.Locale.ROOT) + ".test")
                .status(TenantStatus.ACTIVE)
                .build());
    }

    private String tenantBoundClient(Tenant tenant) {
        String clientId = "pool-client-" + UUID.randomUUID();
        oAuth2ClientRepository.save(OAuth2Client.builder()
                .clientId(clientId)
                .clientSecret(passwordEncoder.encode("pool-client-secret"))
                .clientName("Pool client")
                .redirectUris("[\"https://pool.test/callback\"]")
                .tenant(tenant)
                .build());
        return clientId;
    }

    private List<String> users(Tenant tenant, String prefix, int count) {
        String passwordHash = passwordEncoder.encode(PASSWORD);
        List<String> emails = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            String email = prefix + "-" + i + "-" + UUID.randomUUID() + "@pool.test";
            User user = userRepository.save(User.builder()
                    .email(email).passwordHash(passwordHash)
                    .firstName("Pool").lastName("Login").status(UserStatus.ACTIVE).tenant(tenant).build());
            userEnrollmentRepository.save(UserEnrollment.builder()
                    .user(user).tenant(tenant)
                    .authMethodType(AuthMethodType.FACE)
                    .status(EnrollmentStatus.ENROLLED)
                    .build());
            emails.add(email);
        }
        return emails;
    }

    private record FlowStep(AuthMethodType type, boolean required) {
    }

    private static FlowStep step(AuthMethodType type, boolean required) {
        return new FlowStep(type, required);
    }

    /** The tenant's default APP_LOGIN flow, one SEQUENTIAL step per entry, in order. */
    private void loginFlow(Tenant tenant, FlowStep... steps) {
        AuthFlow flow = AuthFlow.builder().tenant(tenant).name("Login-" + UUID.randomUUID())
                .operationType(OperationType.APP_LOGIN).isDefault(true).isActive(true)
                .steps(new ArrayList<>()).build();
        int order = 1;
        for (FlowStep step : steps) {
            AuthMethod method = authMethodRepository.findByType(step.type()).orElseThrow();
            flow.getSteps().add(AuthFlowStep.builder().authFlow(flow).stepOrder(order++)
                    .authMethod(method).stepType(StepType.SEQUENTIAL).isRequired(step.required()).build());
        }
        authFlowRepository.save(flow);
    }
}
