package com.fivucsas.identity.infrastructure.health;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.actuate.health.Health;
import org.springframework.boot.actuate.health.HealthIndicator;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.time.Duration;

/**
 * Health indicator for the external biometric service (FastAPI).
 * Reports UP/DOWN status in the /actuator/health endpoint.
 *
 * <p>The probe is deliberately NOT routed through the biometric circuit breaker:
 * /actuator/health must reflect the processor directly. It still carries its own
 * short connect and read timeout ({@code biometric.service.health-timeout-ms},
 * default 2000 ms) so a stalled processor cannot block the health endpoint; a
 * timeout reports the same UNKNOWN status as an unreachable processor.</p>
 */
@Component
@Slf4j
public class BiometricServiceHealthIndicator implements HealthIndicator {

    private final RestClient restClient;
    private final String biometricServiceUrl;

    public BiometricServiceHealthIndicator(
            @Value("${biometric.service.url}") String biometricServiceUrl,
            @Value("${biometric.service.health-timeout-ms:2000}") int healthTimeoutMs) {
        this.biometricServiceUrl = biometricServiceUrl;
        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(Duration.ofMillis(healthTimeoutMs));
        requestFactory.setReadTimeout(Duration.ofMillis(healthTimeoutMs));
        this.restClient = RestClient.builder()
                .baseUrl(biometricServiceUrl)
                .requestFactory(requestFactory)
                .build();
    }

    @Override
    public Health health() {
        try {
            restClient.get()
                    .uri("/health")
                    .retrieve()
                    .toBodilessEntity();
            return Health.up()
                    .withDetail("url", biometricServiceUrl)
                    .build();
        } catch (Exception e) {
            log.debug("Biometric service health check failed: {}", e.getMessage());
            return Health.unknown()
                    .withDetail("url", biometricServiceUrl)
                    .withDetail("reason", "Biometric service not deployed yet")
                    .build();
        }
    }
}
