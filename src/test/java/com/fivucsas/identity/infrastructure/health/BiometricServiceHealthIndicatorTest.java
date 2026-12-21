package com.fivucsas.identity.infrastructure.health;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.actuate.health.Health;
import org.springframework.boot.actuate.health.Status;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.util.concurrent.Executors;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("BiometricServiceHealthIndicator")
class BiometricServiceHealthIndicatorTest {

    private static final int DEFAULT_HEALTH_TIMEOUT_MS = 2000;

    private static HttpServer startServer(int responseDelayMs, int status) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/health", exchange -> {
            try {
                Thread.sleep(responseDelayMs);
                exchange.sendResponseHeaders(status, -1);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (IOException ignored) {
                // client gave up on the timed-out request
            } finally {
                exchange.close();
            }
        });
        server.setExecutor(Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r);
            t.setDaemon(true);
            return t;
        }));
        server.start();
        return server;
    }

    private static String baseUrl(HttpServer server) {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @Test
    @DisplayName("health_WhenProcessorStalls_ShouldReportUnknownWithinDefaultTimeout")
    void health_WhenProcessorStalls_ShouldReportUnknownWithinDefaultTimeout() throws Exception {
        HttpServer server = startServer(4000, 200);
        try {
            BiometricServiceHealthIndicator indicator =
                    new BiometricServiceHealthIndicator(baseUrl(server), DEFAULT_HEALTH_TIMEOUT_MS);

            long start = System.nanoTime();
            Health health = indicator.health();
            long elapsedMs = (System.nanoTime() - start) / 1_000_000;

            assertThat(health.getStatus()).isEqualTo(Status.UNKNOWN);
            assertThat(elapsedMs).isLessThan(3000);
        } finally {
            server.stop(0);
        }
    }

    @Test
    @DisplayName("health_WhenTimeoutIsShort_ShouldReportUnknownQuickly")
    void health_WhenTimeoutIsShort_ShouldReportUnknownQuickly() throws Exception {
        HttpServer server = startServer(2000, 200);
        try {
            BiometricServiceHealthIndicator indicator =
                    new BiometricServiceHealthIndicator(baseUrl(server), 150);

            long start = System.nanoTime();
            Health health = indicator.health();
            long elapsedMs = (System.nanoTime() - start) / 1_000_000;

            assertThat(health.getStatus()).isEqualTo(Status.UNKNOWN);
            assertThat(elapsedMs).isLessThan(1000);
        } finally {
            server.stop(0);
        }
    }

    @Test
    @DisplayName("health_WhenProcessorHealthy_ShouldReportUp")
    void health_WhenProcessorHealthy_ShouldReportUp() throws Exception {
        HttpServer server = startServer(0, 200);
        try {
            BiometricServiceHealthIndicator indicator =
                    new BiometricServiceHealthIndicator(baseUrl(server), DEFAULT_HEALTH_TIMEOUT_MS);

            Health health = indicator.health();

            assertThat(health.getStatus()).isEqualTo(Status.UP);
        } finally {
            server.stop(0);
        }
    }

    @Test
    @DisplayName("health_WhenProcessorUnreachable_ShouldReportUnknown")
    void health_WhenProcessorUnreachable_ShouldReportUnknown() throws Exception {
        int freePort;
        try (ServerSocket socket = new ServerSocket(0)) {
            freePort = socket.getLocalPort();
        }
        BiometricServiceHealthIndicator indicator =
                new BiometricServiceHealthIndicator("http://127.0.0.1:" + freePort, DEFAULT_HEALTH_TIMEOUT_MS);

        Health health = indicator.health();

        assertThat(health.getStatus()).isEqualTo(Status.UNKNOWN);
        assertThat(health.getDetails()).containsKey("reason");
    }
}
