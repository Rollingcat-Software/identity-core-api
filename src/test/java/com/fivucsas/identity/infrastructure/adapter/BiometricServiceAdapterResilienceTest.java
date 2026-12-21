package com.fivucsas.identity.infrastructure.adapter;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import java.lang.reflect.Field;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

@DisplayName("BiometricServiceAdapter resilience — circuit breaker, bulkhead, timeout")
class BiometricServiceAdapterResilienceTest {

    private static final String BIO_URL = "http://bio.localhost:8001";
    private static final UUID USER_ID = UUID.fromString("11111111-2222-3333-4444-555555555555");

    private BiometricServiceAdapter adapterWithDefaults(int window, int minCalls, long waitOpenMs,
                                                        int halfOpenCalls) {
        return new BiometricServiceAdapter(RestClient.builder(), BIO_URL, "", 1000, 8000, 30_000,
                window, minCalls, 50, waitOpenMs, halfOpenCalls, 4, 0);
    }

    private static void bindClientField(BiometricServiceAdapter adapter, String fieldName,
                                        RestClient replacement) throws Exception {
        Field field = BiometricServiceAdapter.class.getDeclaredField(fieldName);
        field.setAccessible(true);
        field.set(adapter, replacement);
    }

    private static MockRestServiceServer bindMock(BiometricServiceAdapter adapter) throws Exception {
        Field field = BiometricServiceAdapter.class.getDeclaredField("restClient");
        field.setAccessible(true);
        RestClient original = (RestClient) field.get(adapter);
        RestClient.Builder builder = original.mutate();
        MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
        RestClient mockClient = builder.build();
        bindClientField(adapter, "restClient", mockClient);
        bindClientField(adapter, "longRunningRestClient", mockClient);
        return server;
    }

    private static String failingUrl(String path) {
        return BIO_URL + path;
    }

    @Test
    @DisplayName("a failing processor opens the breaker; the open breaker answers SERVICE_UNAVAILABLE without a call")
    void failingProcessor_opensBreaker_stableOpenResponse() throws Exception {
        BiometricServiceAdapter adapter = adapterWithDefaults(10, 3, 30_000, 1);
        MockRestServiceServer mock = bindMock(adapter);

        for (int i = 0; i < 3; i++) {
            mock.expect(requestTo(failingUrl("/verify-embedding")))
                    .andExpect(method(HttpMethod.POST))
                    .andRespond(withStatus(HttpStatus.INTERNAL_SERVER_ERROR));
        }

        for (int i = 0; i < 3; i++) {
            var result = adapter.verifyEmbedding("tenant", USER_ID, java.util.List.of(0.1));
            assertThat(result).containsEntry("success", false);
        }

        // No expectation queued: a request here fails the test.
        var openResult = adapter.verifyEmbedding("tenant", USER_ID, java.util.List.of(0.1));
        assertThat(openResult)
                .containsEntry("success", false)
                .containsEntry("error_code", BiometricServiceAdapter.ERROR_CODE_SERVICE_UNAVAILABLE);
        mock.verify();
    }

    @Test
    @DisplayName("after the open wait the breaker half-opens and recovers on a healthy processor")
    void afterWait_halfOpen_success_closesBreaker() throws Exception {
        BiometricServiceAdapter adapter = adapterWithDefaults(10, 2, 60, 1);
        MockRestServiceServer mock = bindMock(adapter);

        mock.expect(requestTo(failingUrl("/verify-embedding")))
                .andRespond(withStatus(HttpStatus.BAD_GATEWAY));
        mock.expect(requestTo(failingUrl("/verify-embedding")))
                .andRespond(withStatus(HttpStatus.BAD_GATEWAY));
        mock.expect(requestTo(failingUrl("/verify-embedding")))
                .andRespond(withSuccess("{\"verified\":true}", MediaType.APPLICATION_JSON));
        mock.expect(requestTo(failingUrl("/verify-embedding")))
                .andRespond(withSuccess("{\"verified\":true}", MediaType.APPLICATION_JSON));
        adapter.verifyEmbedding("tenant", USER_ID, java.util.List.of(0.1));
        adapter.verifyEmbedding("tenant", USER_ID, java.util.List.of(0.1));

        assertThat(adapter.verifyEmbedding("tenant", USER_ID, java.util.List.of(0.1)).get("error_code"))
                .isEqualTo(BiometricServiceAdapter.ERROR_CODE_SERVICE_UNAVAILABLE);

        Thread.sleep(100);

        assertThat(adapter.verifyEmbedding("tenant", USER_ID, java.util.List.of(0.1)))
                .containsEntry("verified", true);
        assertThat(adapter.verifyEmbedding("tenant", USER_ID, java.util.List.of(0.1)))
                .containsEntry("verified", true);
        mock.verify();
    }

    @Test
    @DisplayName("half-open permits only the configured number of probes under concurrent calls")
    void halfOpen_limitsProbesUnderConcurrentCalls() throws Exception {
        AtomicInteger mode = new AtomicInteger(1); // 1 = fail (OPEN), 0 = healthy probes
        AtomicInteger probeRequests = new AtomicInteger();
        CountDownLatch probesEntered = new CountDownLatch(2);
        CountDownLatch releaseProbes = new CountDownLatch(1);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/verify-embedding", exchange -> {
            if (mode.get() == 1) {
                exchange.sendResponseHeaders(502, 0);
                exchange.close();
                return;
            }
            probeRequests.incrementAndGet();
            probesEntered.countDown();
            try {
                releaseProbes.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            byte[] body = "{\"verified\":true}".getBytes();
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
        ExecutorService callers = Executors.newFixedThreadPool(6);
        try {
            BiometricServiceAdapter adapter = new BiometricServiceAdapter(
                    RestClient.builder(), "http://127.0.0.1:" + server.getAddress().getPort(),
                    "", 500, 8000, 30_000,
                    10, 2, 50, 50, 2, 16, 0);

            // Two 5xx answers open the breaker (minimumCalls=2, threshold=50%).
            adapter.verifyEmbedding("tenant", USER_ID, List.of(0.1));
            adapter.verifyEmbedding("tenant", USER_ID, List.of(0.1));
            assertThat(adapter.verifyEmbedding("tenant", USER_ID, List.of(0.1)).get("error_code"))
                    .isEqualTo(BiometricServiceAdapter.ERROR_CODE_SERVICE_UNAVAILABLE);
            mode.set(0);
            Thread.sleep(80);

            List<Future<Map<String, Object>>> futures = new ArrayList<>();
            for (int i = 0; i < 6; i++) {
                futures.add(callers.submit(() ->
                        adapter.verifyEmbedding("tenant", USER_ID, List.of(0.1))));
            }
            assertThat(probesEntered.await(5, TimeUnit.SECONDS)).isTrue();
            // Let the remaining callers hit the breaker while the two probes are in flight.
            Thread.sleep(200);
            releaseProbes.countDown();

            int accepted = 0;
            int refused = 0;
            for (Future<Map<String, Object>> f : futures) {
                Map<String, Object> r = f.get(5, TimeUnit.SECONDS);
                if (BiometricServiceAdapter.ERROR_CODE_SERVICE_UNAVAILABLE.equals(r.get("error_code"))) {
                    refused++;
                } else if (Boolean.TRUE.equals(r.get("verified"))) {
                    accepted++;
                }
            }
            assertThat(probeRequests.get()).isEqualTo(2);
            assertThat(accepted).isEqualTo(2);
            assertThat(refused).isEqualTo(4);
        } finally {
            callers.shutdownNow();
            server.stop(0);
        }
    }

    @Test
    @DisplayName("an Error thrown by a half-open probe reopens the breaker and releases the probe permit")
    void halfOpenProbe_throwsError_reopensBreakerAndRecovers() throws Exception {
        BiometricServiceAdapter adapter = adapterWithDefaults(10, 2, 60, 1);
        MockRestServiceServer mock = bindMock(adapter);

        mock.expect(requestTo(failingUrl("/verify-embedding")))
                .andRespond(withStatus(HttpStatus.BAD_GATEWAY));
        mock.expect(requestTo(failingUrl("/verify-embedding")))
                .andRespond(withStatus(HttpStatus.BAD_GATEWAY));
        mock.expect(requestTo(failingUrl("/verify-embedding")))
                .andRespond(request -> {
                    throw new AssertionError("probe failed with an Error");
                });
        mock.expect(requestTo(failingUrl("/verify-embedding")))
                .andRespond(withSuccess("{\"verified\":true}", MediaType.APPLICATION_JSON));
        adapter.verifyEmbedding("tenant", USER_ID, List.of(0.1));
        adapter.verifyEmbedding("tenant", USER_ID, List.of(0.1));

        Thread.sleep(100);
        assertThatThrownBy(() -> adapter.verifyEmbedding("tenant", USER_ID, List.of(0.1)))
                .isInstanceOf(AssertionError.class)
                .hasMessage("probe failed with an Error");

        Thread.sleep(100);
        assertThat(adapter.verifyEmbedding("tenant", USER_ID, List.of(0.1)))
                .containsEntry("verified", true);
        mock.verify();
    }

    @Test
    @DisplayName("a 4xx answer is a healthy processor and never opens the breaker")
    void clientError_isNotCountedAsFailure() throws Exception {
        BiometricServiceAdapter adapter = adapterWithDefaults(10, 1, 30_000, 1);
        MockRestServiceServer mock = bindMock(adapter);

        for (int i = 0; i < 3; i++) {
            mock.expect(requestTo(failingUrl("/verify-embedding")))
                    .andRespond(withStatus(HttpStatus.BAD_REQUEST).body("{\"detail\":\"bad\"}")
                            .contentType(MediaType.APPLICATION_JSON));
        }
        for (int i = 0; i < 3; i++) {
            var result = adapter.verifyEmbedding("tenant", USER_ID, java.util.List.of(0.1));
            assertThat(result).containsEntry("success", false).doesNotContainKey("error_code");
        }
        mock.verify();
    }

    @Test
    @DisplayName("a slow processor times out, counts as failure and opens the breaker")
    void slowProcessor_timesOut_opensBreaker() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            requests.incrementAndGet();
            try {
                Thread.sleep(400);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            byte[] body = "{\"status\":\"ok\"}".getBytes();
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        try {
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            BiometricServiceAdapter adapter = new BiometricServiceAdapter(
                    RestClient.builder(), baseUrl, "", 500, 100, 30_000,
                    10, 1, 50, 30_000, 1, 4, 0);

            var first = adapter.checkHealth();
            assertThat(first).containsEntry("success", false);

            var second = adapter.checkHealth();
            assertThat(second)
                    .containsEntry("success", false)
                    .containsEntry("error_code", BiometricServiceAdapter.ERROR_CODE_SERVICE_UNAVAILABLE);
            assertThat(requests.get()).isEqualTo(1);
        } finally {
            server.stop(0);
        }
    }

    @Test
    @DisplayName("interactive verify calls use the interactive timeout; enrollment calls use the long timeout")
    void readTimeouts_appliedToTheRightCalls() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            requests.incrementAndGet();
            try {
                Thread.sleep(400);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            byte[] body = "{\"verified\":true,\"success\":true}".getBytes();
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        try {
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            BiometricServiceAdapter adapter = new BiometricServiceAdapter(
                    RestClient.builder(), baseUrl, "", 500, 100, 1000,
                    10, 10, 50, 30_000, 1, 4, 0);

            var verify = adapter.verifyEmbedding("tenant", USER_ID, List.of(0.1));
            assertThat(verify).containsEntry("success", false);

            var enrollEmbedding = adapter.enrollEmbedding("tenant", USER_ID, List.of(0.1));
            assertThat(enrollEmbedding).containsEntry("success", true);

            MockMultipartFile face = new MockMultipartFile(
                    "file", "face.jpg", "image/jpeg", "fake".getBytes());
            var enrollFace = adapter.enrollFace(USER_ID, face, "tenant", null, null, false);
            assertThat(enrollFace).containsEntry("success", true);

            assertThat(requests.get()).isEqualTo(3);
        } finally {
            server.stop(0);
        }
    }

    @Test
    @DisplayName("BiometricProcessorClient document-scan and video-interview use the long-running timeout")
    void processorClient_documentScanAndVideoInterview_useLongTimeout() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            try {
                Thread.sleep(400);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            byte[] body = "{\"success\":true}".getBytes();
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        try {
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            BiometricProcessorClient client = new BiometricProcessorClient(
                    RestClient.builder(), baseUrl, "", 500, 1000);

            assertThat(client.documentScan("ZmFrZQ==")).containsEntry("success", true);
            assertThat(client.videoInterviewUpload("ZmFrZQ==", "video/mp4"))
                    .containsEntry("success", true);
        } finally {
            server.stop(0);
        }
    }
}
