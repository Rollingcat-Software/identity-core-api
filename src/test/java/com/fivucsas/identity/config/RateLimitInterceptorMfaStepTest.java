package com.fivucsas.identity.config;

import com.fivucsas.identity.exception.RateLimitExceededException;
import com.fivucsas.identity.security.RateLimitService;
import com.fivucsas.identity.security.TrustedProxyIpResolver;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * AUDIT_2026-04-28_SECURITY.md SEC-P1 #4: confirms POST /auth/mfa/step now
 * passes through the MFA_STEP rate-limit bucket and surfaces a 429 with
 * Retry-After when the budget is exhausted. Pre-fix the path matched no
 * branch in {@link RateLimitInterceptor} and brute-force was unthrottled.
 *
 * Uses the real {@link RateLimitService} (Bucket4j in-memory buckets) so
 * the test exercises the actual token-bucket behavior, not just the
 * branch wiring.
 */
@DisplayName("RateLimitInterceptor — MFA step bucket (SEC-P1 #4)")
class RateLimitInterceptorMfaStepTest {

    private RateLimitService rateLimitService;
    private RateLimitInterceptor interceptor;

    @BeforeEach
    void setUp() {
        rateLimitService = new RateLimitService();
        interceptor = new RateLimitInterceptor(
                rateLimitService, new TrustedProxyIpResolver("127.0.0.1/32,::1/128"));
    }

    @Test
    @DisplayName("First /auth/mfa/step request from a new IP is allowed")
    void mfaStep_FirstAttempt_ShouldBeAllowed() throws Exception {
        HttpServletRequest req = mockRequest("/api/v1/auth/mfa/step", "10.0.0.1");
        HttpServletResponse res = new MockHttpServletResponse();

        boolean allowed = interceptor.preHandle(req, res, new Object());

        assertThat(allowed).isTrue();
    }

    @Test
    @DisplayName("31st /auth/mfa/step in the same minute throws 429 with Retry-After")
    void mfaStep_OverLimit_ShouldThrow429WithRetryAfter() throws Exception {
        HttpServletRequest req = mockRequest("/api/v1/auth/mfa/step", "10.0.0.2");
        // Burn the bucket — 30/min cap.
        for (int i = 0; i < 30; i++) {
            interceptor.preHandle(req, new MockHttpServletResponse(), new Object());
        }

        // 31st attempt — must be blocked AND the Retry-After header must be
        // populated on the response (RFC 6585 §4).
        MockHttpServletResponse blockedRes = new MockHttpServletResponse();
        assertThatThrownBy(() -> interceptor.preHandle(req, blockedRes, new Object()))
                .isInstanceOf(RateLimitExceededException.class)
                .hasMessageContaining("MFA step");

        String retryAfter = blockedRes.getHeader("Retry-After");
        assertThat(retryAfter)
                .as("Retry-After header MUST be set on 429 per RFC 6585 §4")
                .isNotNull();
        assertThat(Long.parseLong(retryAfter))
                .as("Retry-After must be a non-negative integer (seconds)")
                .isGreaterThanOrEqualTo(0);
    }

    @Test
    @DisplayName("Different IPs get independent /auth/mfa/step buckets")
    void mfaStep_DifferentIps_ShouldGetSeparateBuckets() throws Exception {
        HttpServletRequest reqA = mockRequest("/api/v1/auth/mfa/step", "10.0.0.3");
        for (int i = 0; i < 30; i++) {
            interceptor.preHandle(reqA, new MockHttpServletResponse(), new Object());
        }

        // Same path, different IP — must still be allowed.
        HttpServletRequest reqB = mockRequest("/api/v1/auth/mfa/step", "10.0.0.4");
        boolean allowedB = interceptor.preHandle(reqB, new MockHttpServletResponse(), new Object());
        assertThat(allowedB).isTrue();
    }

    @Test
    @DisplayName("K4: spoofed X-Forwarded-For from an untrusted peer maps to the same bucket")
    void mfaStep_SpoofedXffFromUntrustedPeer_SharesBucket() throws Exception {
        // The peer is NOT a trusted proxy, so XFF must be ignored. Each request
        // carries a different spoofed XFF; the 31st must still be blocked.
        for (int i = 0; i < 31; i++) {
            MockHttpServletRequest req = new MockHttpServletRequest();
            req.setRequestURI("/api/v1/auth/mfa/step");
            req.setRemoteAddr("203.0.113.50");
            req.addHeader("X-Forwarded-For", "198.51.100." + i);
            if (i < 30) {
                assertThat(interceptor.preHandle(req, new MockHttpServletResponse(), new Object())).isTrue();
            } else {
                assertThatThrownBy(() -> interceptor.preHandle(req, new MockHttpServletResponse(), new Object()))
                        .isInstanceOf(RateLimitExceededException.class);
            }
        }
    }

    @Test
    @DisplayName("K4: from a trusted proxy the right-most XFF hop selects the bucket")
    void mfaStep_TrustedProxy_UsesRightMostUntrustedHop() throws Exception {
        RateLimitService service = new RateLimitService();
        RateLimitInterceptor proxied = new RateLimitInterceptor(
                service, new TrustedProxyIpResolver("172.18.0.0/16"));

        // Distinct real clients behind the same Traefik peer must get separate buckets.
        for (String client : new String[] {"198.51.100.1", "198.51.100.2"}) {
            MockHttpServletRequest req = new MockHttpServletRequest();
            req.setRequestURI("/api/v1/auth/mfa/step");
            req.setRemoteAddr("172.18.0.2");
            // Client-controlled prefix + the hop Traefik appended.
            req.addHeader("X-Forwarded-For", "10.9.9.9, " + client);
            assertThat(proxied.preHandle(req, new MockHttpServletResponse(), new Object())).isTrue();
        }

        // The real client exhausting its bucket is not rescued by a spoofed prefix.
        for (int i = 0; i < 30; i++) {
            MockHttpServletRequest req = new MockHttpServletRequest();
            req.setRequestURI("/api/v1/auth/mfa/step");
            req.setRemoteAddr("172.18.0.2");
            req.addHeader("X-Forwarded-For", "203.0.113." + i + ", 198.51.100.3");
            proxied.preHandle(req, new MockHttpServletResponse(), new Object());
        }
        MockHttpServletRequest blocked = new MockHttpServletRequest();
        blocked.setRequestURI("/api/v1/auth/mfa/step");
        blocked.setRemoteAddr("172.18.0.2");
        blocked.addHeader("X-Forwarded-For", "203.0.113.200, 198.51.100.3");
        assertThatThrownBy(() -> proxied.preHandle(blocked, new MockHttpServletResponse(), new Object()))
                .isInstanceOf(RateLimitExceededException.class);
    }

    private HttpServletRequest mockRequest(String uri, String remoteAddr) {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setRequestURI(uri);
        r.setRemoteAddr(remoteAddr);
        return r;
    }
}
