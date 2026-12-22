package com.fivucsas.identity.config;

import com.fivucsas.identity.exception.RateLimitExceededException;
import com.fivucsas.identity.security.RateLimitService;
import com.fivucsas.identity.security.TrustedProxyIpResolver;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.NonNull;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

/**
 * Interceptor for applying rate limiting to authentication endpoints.
 *
 * Applied to:
 * - /api/v1/auth/login (+ /oauth2/authorize/complete)
 * - /api/v1/auth/register
 * - /api/v1/auth/mfa/qr-generate
 * - /api/v1/auth/mfa/step (SEC-P1 #4 — closes per-step OTP brute-force gap)
 * - /api/v1/oauth2/clients/{id}/public
 * - /api/v1/biometric/** and /api/v1/auth/2fa/verify-method, per signed-in user
 *   (each call is work for the biometric-processor that every tenant shares)
 *
 * @author FIVUCSAS Team
 * @since 1.0.0
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class RateLimitInterceptor implements HandlerInterceptor {

    private static final String BIOMETRIC_PATH = "/api/v1/biometric/";
    private static final String BIOMETRIC_HEALTH_PATH = BIOMETRIC_PATH + "health";
    private static final String BIOMETRIC_PUZZLES_PATH = BIOMETRIC_PATH + "puzzles/";

    private final RateLimitService rateLimitService;
    private final TrustedProxyIpResolver trustedProxyIpResolver;

    @Override
    public boolean preHandle(
        @NonNull HttpServletRequest request,
        @NonNull HttpServletResponse response,
        @NonNull Object handler) throws Exception {

        String path = request.getRequestURI();
        String clientIp = getClientIP(request);

        // Apply rate limiting based on endpoint
        if (path.contains("/auth/login") || path.contains("/oauth2/authorize/complete")) {
            // Hosted-login completion rides the same bucket as /auth/login because it
            // is the terminal step of a user-initiated login from an anonymous browser
            if (!rateLimitService.allowLoginAttempt(clientIp)) {
                long retryAfter = rateLimitService.getSecondsUntilRefill(
                    clientIp,
                    RateLimitService.RateLimitType.LOGIN
                );
                // RFC 6585 §4: 429 responses SHOULD carry Retry-After so clients can
                // back off deterministically instead of tight-looping.
                response.setHeader("Retry-After", String.valueOf(retryAfter));
                throw new RateLimitExceededException(
                    "Too many login attempts. Please try again later.",
                    retryAfter
                );
            }
        } else if (path.contains("/auth/register")) {
            if (!rateLimitService.allowRegistrationAttempt(clientIp)) {
                long retryAfter = rateLimitService.getSecondsUntilRefill(
                    clientIp,
                    RateLimitService.RateLimitType.REGISTRATION
                );
                response.setHeader("Retry-After", String.valueOf(retryAfter));
                throw new RateLimitExceededException(
                    "Too many registration attempts. Please try again later.",
                    retryAfter
                );
            }
        } else if (path.contains("/oauth2/clients/") && path.endsWith("/public")) {
            // Public branding endpoint — rate-limit against scraping/brute-force of client_ids
            if (!rateLimitService.allowBiometricVerification(clientIp)) {
                long retryAfter = rateLimitService.getSecondsUntilRefill(
                    clientIp,
                    RateLimitService.RateLimitType.BIOMETRIC
                );
                response.setHeader("Retry-After", String.valueOf(retryAfter));
                throw new RateLimitExceededException(
                    "Too many client metadata requests. Please wait and try again.",
                    retryAfter
                );
            }
        } else if (path.contains("/auth/mfa/qr-generate")) {
            // Defend against broken clients looping on QR generation.
            // Uses the biometric bucket (20/min per IP) — matches the expected legitimate rate.
            if (!rateLimitService.allowBiometricVerification(clientIp)) {
                long retryAfter = rateLimitService.getSecondsUntilRefill(
                    clientIp,
                    RateLimitService.RateLimitType.BIOMETRIC
                );
                response.setHeader("Retry-After", String.valueOf(retryAfter));
                throw new RateLimitExceededException(
                    "Too many QR generation requests. Please wait and try again.",
                    retryAfter
                );
            }
        } else if (path.contains("/auth/mfa/step")) {
            // AUDIT_2026-04-28_SECURITY.md SEC-P1 #4: prior to this commit
            // /auth/mfa/step had no rate-limit bucket, so an attacker holding
            // a stolen MFA session token could brute-force a 6-digit OTP at
            // line-rate. 30/min/IP closes that without throttling legitimate
            // re-entry of fat-fingered codes.
            if (!rateLimitService.allowMfaStepAttempt(clientIp)) {
                long retryAfter = rateLimitService.getSecondsUntilRefill(
                    clientIp,
                    RateLimitService.RateLimitType.MFA_STEP
                );
                response.setHeader("Retry-After", String.valueOf(retryAfter));
                throw new RateLimitExceededException(
                    "Too many MFA step attempts. Please wait and try again.",
                    retryAfter
                );
            }
        } else if (path.startsWith(BIOMETRIC_PUZZLES_PATH)) {
            // Training puzzles: one cheap call per finished challenge, no model runs.
            String caller = callerOf(request, clientIp);
            if (!rateLimitService.allowApiCall(caller)) {
                throw tooManyBiometricRequests(response, caller, RateLimitService.RateLimitType.API);
            }
        } else if (path.contains("/auth/2fa/verify-method")
                || (path.startsWith(BIOMETRIC_PATH) && !path.equals(BIOMETRIC_HEALTH_PATH))) {
            String caller = callerOf(request, clientIp);
            if (!rateLimitService.allowBiometricVerification(caller)) {
                throw tooManyBiometricRequests(response, caller, RateLimitService.RateLimitType.BIOMETRIC);
            }
        }

        return true;
    }

    /** Per user, so that people behind one school or office address do not share a budget. */
    private static String callerOf(HttpServletRequest request, String clientIp) {
        return request.getUserPrincipal() != null ? "user:" + request.getUserPrincipal().getName() : clientIp;
    }

    private RateLimitExceededException tooManyBiometricRequests(HttpServletResponse response, String caller,
                                                                RateLimitService.RateLimitType type) {
        long retryAfter = rateLimitService.getSecondsUntilRefill(caller, type);
        response.setHeader("Retry-After", String.valueOf(retryAfter));
        return new RateLimitExceededException(
                "Too many biometric requests. Please wait and try again.", retryAfter);
    }

    private String getClientIP(HttpServletRequest request) {
        return trustedProxyIpResolver.resolve(request);
    }
}
