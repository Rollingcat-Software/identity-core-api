package com.fivucsas.identity.infrastructure.adapter;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import java.lang.reflect.Field;
import java.net.InetSocketAddress;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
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
        return new BiometricServiceAdapter(RestClient.builder(), BIO_URL, "", 1000, 8000,
                window, minCalls, 50, waitOpenMs, halfOpenCalls, 4, 0);
    }

    private static MockRestServiceServer bindMock(BiometricServiceAdapter adapter) throws Exception {
        Field field = BiometricServiceAdapter.class.getDeclaredField("restClient");
        field.setAccessible(true);
        RestClient original = (RestClient) field.get(adapter);
        RestClient.Builder builder = original.mutate();
        MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
        field.set(adapter, builder.build());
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
                    RestClient.builder(), baseUrl, "", 500, 100,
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
}
