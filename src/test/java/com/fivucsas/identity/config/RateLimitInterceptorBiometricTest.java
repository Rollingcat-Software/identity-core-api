package com.fivucsas.identity.config;

import com.fivucsas.identity.exception.RateLimitExceededException;
import com.fivucsas.identity.security.RateLimitService;
import com.fivucsas.identity.security.TrustedProxyIpResolver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.handler.MappedInterceptor;

import java.security.Principal;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@DisplayName("RateLimitInterceptor: biometric calls per user")
class RateLimitInterceptorBiometricTest {

    private static final int BIOMETRIC_CALLS_PER_MINUTE = 20;

    private final RateLimitInterceptor interceptor = new RateLimitInterceptor(
            rateLimits(), new TrustedProxyIpResolver("127.0.0.1/32,::1/128"));

    /** The service with the defaults that Spring injects for the general API budget. */
    private static RateLimitService rateLimits() {
        RateLimitService service = new RateLimitService();
        ReflectionTestUtils.setField(service, "apiCapacity", 100);
        ReflectionTestUtils.setField(service, "apiWindowMinutes", 1);
        return service;
    }

    @ParameterizedTest
    @DisplayName("the 21st call of one user within a minute is refused with 429 and Retry-After")
    @ValueSource(strings = {"/api/v1/biometric/search", "/api/v1/biometric/verify/some-user",
            "/api/v1/biometric/voice/search", "/api/v1/auth/2fa/verify-method"})
    void overTheLimit_isRefused(String path) throws Exception {
        for (int i = 0; i < BIOMETRIC_CALLS_PER_MINUTE; i++) {
            assertThat(call(path, "alice")).isTrue();
        }

        MockHttpServletResponse refused = new MockHttpServletResponse();
        assertThatThrownBy(() -> interceptor.preHandle(request(path, "alice"), refused, new Object()))
                .isInstanceOf(RateLimitExceededException.class);
        assertThat(refused.getHeader("Retry-After")).isNotNull();
    }

    @Test
    @DisplayName("users behind one address do not share a budget, one user's paths do")
    void budget_isPerUser() throws Exception {
        for (int i = 0; i < BIOMETRIC_CALLS_PER_MINUTE; i++) {
            call("/api/v1/biometric/search", "alice");
        }

        assertThat(call("/api/v1/biometric/search", "bob")).isTrue();
        assertThatThrownBy(() -> call("/api/v1/biometric/voice/search", "alice"))
                .isInstanceOf(RateLimitExceededException.class);
    }

    @Test
    @DisplayName("health checks are not limited, training puzzles use the general API budget")
    void cheapCalls_areNotHeldToTheBiometricBudget() throws Exception {
        for (int i = 0; i < 2 * BIOMETRIC_CALLS_PER_MINUTE; i++) {
            assertThat(call("/api/v1/biometric/health", "alice")).isTrue();
            assertThat(call("/api/v1/biometric/puzzles/verify-challenge", "alice")).isTrue();
        }
    }

    @Test
    @DisplayName("the interceptor is registered for the biometric endpoints")
    void interceptor_coversTheBiometricPaths() {
        var registry = new InterceptorRegistry() {
            List<Object> all() {
                return getInterceptors();
            }
        };

        new WebMvcConfig(interceptor).addInterceptors(registry);

        assertThat(registry.all()).anySatisfy(registered -> {
            assertThat(registered).isInstanceOf(MappedInterceptor.class);
            assertThat(((MappedInterceptor) registered).getInterceptor()).isSameAs(interceptor);
            assertThat(((MappedInterceptor) registered).getPathPatterns()).contains("/api/v1/biometric/**");
        });
    }

    private boolean call(String path, String user) throws Exception {
        return interceptor.preHandle(request(path, user), new MockHttpServletResponse(), new Object());
    }

    private static MockHttpServletRequest request(String path, String user) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", path);
        request.setRemoteAddr("203.0.113.7");
        Principal principal = () -> user;
        request.setUserPrincipal(principal);
        return request;
    }
}
