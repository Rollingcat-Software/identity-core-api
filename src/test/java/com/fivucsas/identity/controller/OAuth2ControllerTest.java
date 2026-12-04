package com.fivucsas.identity.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fivucsas.identity.application.port.output.CachePort;
import com.fivucsas.identity.application.port.output.OAuth2ClientRepositoryPort;
import com.fivucsas.identity.domain.repository.TenantRepository;
import com.fivucsas.identity.repository.MfaSessionRepository;
import com.fivucsas.identity.repository.UserRepository;
import com.fivucsas.identity.application.service.OAuth2Service;
import com.fivucsas.identity.entity.OAuth2Client;
import com.fivucsas.identity.infrastructure.email.EmailService;
import com.fivucsas.identity.infrastructure.otp.OtpService;
import com.fivucsas.identity.infrastructure.sms.SmsService;
import com.fivucsas.identity.security.JwtAuthenticationFilter;
import com.fivucsas.identity.security.RateLimitService;
import com.fivucsas.identity.security.TrustedProxyIpResolver;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.Import;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@WebMvcTest(controllers = OAuth2Controller.class,
        excludeAutoConfiguration = {
            org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration.class,
            org.springframework.boot.autoconfigure.security.servlet.SecurityFilterAutoConfiguration.class
        })
@ActiveProfiles("test")
@Import(TrustedProxyIpResolver.class)
@AutoConfigureMockMvc(addFilters = false)
@DisplayName("OAuth2 Controller Tests")
class OAuth2ControllerTest {

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;

    @MockBean private OAuth2Service oAuth2Service;
    @MockBean private OAuth2ClientRepositoryPort oAuth2ClientRepository;
    @MockBean private MfaSessionRepository mfaSessionRepository;
    @MockBean private com.fivucsas.identity.domain.repository.UserRepository domainUserRepository;
    @MockBean private com.fivucsas.identity.application.port.output.AuditLogPort auditLogPort;

    // Security and infrastructure beans
    @MockBean private TenantRepository tenantRepository;
    @MockBean private UserRepository userRepository;
    @MockBean private JwtAuthenticationFilter jwtAuthenticationFilter;
    @MockBean private UserDetailsService userDetailsService;
    @MockBean private RateLimitService rateLimitService;
    @MockBean private PasswordEncoder passwordEncoder;
    @MockBean private CachePort cachePort;
    @MockBean private RedisConnectionFactory redisConnectionFactory;
    @MockBean private StringRedisTemplate stringRedisTemplate;
    @MockBean private OtpService otpService;
    @MockBean private EmailService emailService;
    @MockBean private SmsService smsService;

    @BeforeEach
    void allowRateLimiter() {
        // Rate-limit interceptor now covers /api/v1/oauth2/** — pass-through for tests.
        when(rateLimitService.allowLoginAttempt(anyString())).thenReturn(true);
        when(rateLimitService.allowRegistrationAttempt(anyString())).thenReturn(true);
        when(rateLimitService.allowBiometricVerification(anyString())).thenReturn(true);
    }

    @Test
    @DisplayName("GET /api/v1/oauth2/authorize - Unsupported response_type")
    void authorize_WhenInvalidResponseType_ShouldReturn400() throws Exception {
        mockMvc.perform(get("/api/v1/oauth2/authorize")
                        .param("client_id", "test-client")
                        .param("redirect_uri", "https://example.com/cb")
                        .param("response_type", "token"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("unsupported_response_type"));
    }

    @Test
    @DisplayName("GET /api/v1/oauth2/authorize - Invalid client")
    void authorize_WhenInvalidClient_ShouldReturn400() throws Exception {
        when(oAuth2Service.validateClient("bad-client", "https://example.com/cb"))
                .thenThrow(new IllegalArgumentException("Invalid client_id: bad-client"));

        mockMvc.perform(get("/api/v1/oauth2/authorize")
                        .param("client_id", "bad-client")
                        .param("redirect_uri", "https://example.com/cb")
                        .param("response_type", "code"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_request"));
    }

    @Test
    @DisplayName("GET /api/v1/oauth2/authorize - Unauthenticated returns auth action")
    void authorize_WhenUnauthenticated_ShouldReturnAuthAction() throws Exception {
        OAuth2Client client = mock(OAuth2Client.class);
        when(client.getClientName()).thenReturn("Test App");
        when(oAuth2Service.validateClient("test-client", "https://example.com/cb")).thenReturn(client);

        mockMvc.perform(get("/api/v1/oauth2/authorize")
                        .param("client_id", "test-client")
                        .param("redirect_uri", "https://example.com/cb")
                        .param("response_type", "code")
                        .param("state", "xyz"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.action").value("authenticate"))
                .andExpect(jsonPath("$.client_name").value("Test App"))
                .andExpect(jsonPath("$.state").value("xyz"));
    }

    @Test
    @DisplayName("POST /api/v1/oauth2/token - Unsupported grant_type")
    void token_WhenInvalidGrantType_ShouldReturn400() throws Exception {
        mockMvc.perform(post("/api/v1/oauth2/token")
                        .param("grant_type", "client_credentials")
                        .param("code", "some-code")
                        .param("redirect_uri", "https://example.com/cb")
                        .param("client_id", "test-client"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("unsupported_grant_type"));
    }

    @Test
    @DisplayName("POST /api/v1/oauth2/token - Success")
    void token_WhenValidCode_ShouldReturnTokens() throws Exception {
        Map<String, Object> tokens = new LinkedHashMap<>();
        tokens.put("access_token", "jwt-token");
        tokens.put("token_type", "Bearer");
        tokens.put("expires_in", 3600L);
        tokens.put("id_token", "id-jwt");
        when(oAuth2Service.exchangeCode(eq("valid-code"), eq("test-client"),
                eq("https://example.com/cb"), isNull(), isNull(), any(), any()))
                .thenReturn(tokens);

        mockMvc.perform(post("/api/v1/oauth2/token")
                        .param("grant_type", "authorization_code")
                        .param("code", "valid-code")
                        .param("redirect_uri", "https://example.com/cb")
                        .param("client_id", "test-client"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").value("jwt-token"))
                .andExpect(jsonPath("$.token_type").value("Bearer"))
                .andExpect(jsonPath("$.id_token").value("id-jwt"));
    }

    @Test
    @DisplayName("POST /api/v1/oauth2/token - With PKCE code_verifier")
    void token_WhenPkceCodeVerifier_ShouldPassToService() throws Exception {
        Map<String, Object> tokens = new LinkedHashMap<>();
        tokens.put("access_token", "jwt-token");
        tokens.put("token_type", "Bearer");
        tokens.put("expires_in", 3600L);
        tokens.put("id_token", "id-jwt");
        when(oAuth2Service.exchangeCode(eq("valid-code"), eq("test-client"),
                eq("https://example.com/cb"), isNull(), eq("my-verifier"), any(), any()))
                .thenReturn(tokens);

        mockMvc.perform(post("/api/v1/oauth2/token")
                        .param("grant_type", "authorization_code")
                        .param("code", "valid-code")
                        .param("redirect_uri", "https://example.com/cb")
                        .param("client_id", "test-client")
                        .param("code_verifier", "my-verifier"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").value("jwt-token"));
    }

    @Test
    @DisplayName("POST /api/v1/oauth2/token - Invalid code")
    void token_WhenInvalidCode_ShouldReturn400() throws Exception {
        // Phase D5a: service now throws PkceVerificationException for missing/
        // expired codes so the controller can audit + rate-limit. Wire format
        // remains invalid_grant (RFC 6749 §5.2) so SDK behaviour is unchanged.
        when(oAuth2Service.exchangeCode(anyString(), anyString(), anyString(), any(), any(), any(), any()))
                .thenThrow(new com.fivucsas.identity.domain.exception.PkceVerificationException(
                        "test-client",
                        com.fivucsas.identity.domain.model.PkceFailureReason.CODE_NOT_FOUND,
                        "Invalid or expired authorization code"));
        when(rateLimitService.recordAndAllowPkceFailure("test-client")).thenReturn(true);

        mockMvc.perform(post("/api/v1/oauth2/token")
                        .param("grant_type", "authorization_code")
                        .param("code", "bad-code")
                        .param("redirect_uri", "https://example.com/cb")
                        .param("client_id", "test-client"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_grant"));

        verify(auditLogPort).logPkceFailure(eq("test-client"), any(), eq("CODE_NOT_FOUND"));
    }

    @Test
    @DisplayName("GET /api/v1/oauth2/userinfo - Missing bearer token")
    void userInfo_WhenNoToken_ShouldReturn401() throws Exception {
        mockMvc.perform(get("/api/v1/oauth2/userinfo"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_token"));
    }

    @Test
    @DisplayName("GET /api/v1/oauth2/userinfo - Success")
    void userInfo_WhenValidToken_ShouldReturnClaims() throws Exception {
        Map<String, Object> claims = Map.of(
                "sub", "user-id-123",
                "email", "user@test.com",
                "name", "Test User");
        when(oAuth2Service.getUserInfo("valid-jwt")).thenReturn(claims);

        mockMvc.perform(get("/api/v1/oauth2/userinfo")
                        .header("Authorization", "Bearer valid-jwt"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sub").value("user-id-123"))
                .andExpect(jsonPath("$.email").value("user@test.com"));
    }

    @Test
    @DisplayName("GET /api/v1/oauth2/userinfo - Invalid token")
    void userInfo_WhenInvalidToken_ShouldReturn401() throws Exception {
        when(oAuth2Service.getUserInfo("bad-jwt")).thenThrow(new RuntimeException("Token expired"));

        mockMvc.perform(get("/api/v1/oauth2/userinfo")
                        .header("Authorization", "Bearer bad-jwt"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_token"));
    }

    @Test
    @DisplayName("GET /api/v1/oauth2/authorize - display=page issues 302 to hosted login")
    void authorize_WhenDisplayPage_ShouldRedirectToHostedLogin() throws Exception {
        OAuth2Client client = mock(OAuth2Client.class);
        when(client.getClientName()).thenReturn("Test App");
        when(oAuth2Service.validateClient("test-client", "https://example.com/cb")).thenReturn(client);

        mockMvc.perform(get("/api/v1/oauth2/authorize")
                        .param("client_id", "test-client")
                        .param("redirect_uri", "https://example.com/cb")
                        .param("response_type", "code")
                        .param("state", "xyz")
                        .param("display", "page"))
                .andExpect(status().isFound())
                .andExpect(header().string("Location",
                        org.hamcrest.Matchers.containsString("verify.fivucsas.com/login")))
                .andExpect(header().string("Location",
                        org.hamcrest.Matchers.containsString("client_id=test-client")))
                .andExpect(header().string("Location",
                        org.hamcrest.Matchers.containsString("state=xyz")));
    }

    @Test
    @DisplayName("GET /api/v1/oauth2/authorize - display=page with ui_locales forwards to hosted login")
    void authorize_WhenDisplayPageWithUiLocales_ShouldForwardLocale() throws Exception {
        OAuth2Client client = mock(OAuth2Client.class);
        when(client.getClientName()).thenReturn("Test App");
        when(oAuth2Service.validateClient("test-client", "https://example.com/cb")).thenReturn(client);

        mockMvc.perform(get("/api/v1/oauth2/authorize")
                        .param("client_id", "test-client")
                        .param("redirect_uri", "https://example.com/cb")
                        .param("response_type", "code")
                        .param("display", "page")
                        .param("ui_locales", "tr"))
                .andExpect(status().isFound())
                .andExpect(header().string("Location",
                        org.hamcrest.Matchers.containsString("ui_locales=tr")));
    }

    @Test
    @DisplayName("GET /api/v1/oauth2/authorize - HTML Accept alone (no display=page) does NOT redirect")
    void authorize_WhenAcceptHtmlWithoutDisplayPage_ShouldReturnJson() throws Exception {
        // The SDK always sets display=page explicitly — the old Accept: text/html
        // fallback was redundant and could accidentally redirect XHR callers whose
        // headers happened to include text/html. Dropping it requires display=page.
        OAuth2Client client = mock(OAuth2Client.class);
        when(client.getClientName()).thenReturn("Test App");
        when(oAuth2Service.validateClient("test-client", "https://example.com/cb")).thenReturn(client);

        mockMvc.perform(get("/api/v1/oauth2/authorize")
                        .param("client_id", "test-client")
                        .param("redirect_uri", "https://example.com/cb")
                        .param("response_type", "code")
                        .header("Accept", "text/html,application/xhtml+xml,application/json"))
                .andExpect(status().isOk())
                // Must NOT be 302 — the old isHtmlAccept branch would have redirected.
                .andExpect(header().doesNotExist(HttpHeaders.LOCATION));
    }

    @Test
    @DisplayName("GET /api/v1/oauth2/clients/{id}/public - unknown client returns 404")
    void getClientPublicMeta_WhenUnknown_ShouldReturn404() throws Exception {
        when(oAuth2ClientRepository.findByClientIdAndActiveTrue("ghost"))
                .thenReturn(java.util.Optional.empty());

        mockMvc.perform(get("/api/v1/oauth2/clients/ghost/public"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error").value("not_found"));
    }

    @Test
    @DisplayName("GET /api/v1/oauth2/clients/{id}/public - registered redirect_uri is reported allowed")
    void getClientPublicMeta_WhenRedirectUriRegistered_ShouldReportAllowed() throws Exception {
        OAuth2Client client = publicMetaClient();
        when(client.isRedirectUriAllowed("fivucsas://callback")).thenReturn(true);

        mockMvc.perform(get("/api/v1/oauth2/clients/fivucsas-mobile/public")
                        .param("redirect_uri", "fivucsas://callback"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.client_id").value("fivucsas-mobile"))
                .andExpect(jsonPath("$.redirect_uri_allowed").value(true));
    }

    @Test
    @DisplayName("GET /api/v1/oauth2/clients/{id}/public - unregistered redirect_uri is reported not allowed")
    void getClientPublicMeta_WhenRedirectUriNotRegistered_ShouldReportNotAllowed() throws Exception {
        OAuth2Client client = publicMetaClient();
        when(client.isRedirectUriAllowed("intent://evil#Intent;end")).thenReturn(false);

        mockMvc.perform(get("/api/v1/oauth2/clients/fivucsas-mobile/public")
                        .param("redirect_uri", "intent://evil#Intent;end"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.redirect_uri_allowed").value(false));
    }

    @Test
    @DisplayName("GET /api/v1/oauth2/clients/{id}/public - without redirect_uri the flag is absent")
    void getClientPublicMeta_WhenNoRedirectUri_ShouldOmitAllowedFlag() throws Exception {
        publicMetaClient();

        mockMvc.perform(get("/api/v1/oauth2/clients/fivucsas-mobile/public"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.redirect_uri_allowed").doesNotExist());
    }

    private OAuth2Client publicMetaClient() {
        OAuth2Client client = mock(OAuth2Client.class);
        when(client.isValid()).thenReturn(true);
        when(client.getClientId()).thenReturn("fivucsas-mobile");
        when(client.getClientName()).thenReturn("FIVUCSAS Mobile");
        when(client.isCrossTenant()).thenReturn(true);
        when(oAuth2ClientRepository.findByClientIdAndActiveTrue("fivucsas-mobile"))
                .thenReturn(java.util.Optional.of(client));
        return client;
    }

    @Test
    @DisplayName("POST /api/v1/oauth2/authorize/complete - missing fields return 400")
    void authorizeComplete_WhenMissingFields_ShouldReturn400() throws Exception {
        mockMvc.perform(post("/api/v1/oauth2/authorize/complete")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_request"))
                .andExpect(jsonPath("$.error_description").exists());
    }

    @Test
    @DisplayName("POST /authorize/complete - invalid redirectUri pattern returns OAuth2 400 invalid_request")
    void authorizeComplete_WhenRedirectUriMalformed_ShouldReturn400() throws Exception {
        // Sec-P2 #7 (2026-04-29): Bean Validation rejects junk redirect_uri
        // before the controller body runs. Local exception handler must rewrite
        // the standard Spring 400 into the OAuth 2.0 error shape so RFC 6749 §5.2
        // is preserved (error + error_description, optional state echo).
        String body = "{" +
                "\"mfaSessionToken\":\"abc-token\"," +
                "\"clientId\":\"some-client\"," +
                "\"redirectUri\":\"not a url\"," +
                "\"state\":\"echo-me-back-please\"" +
                "}";

        mockMvc.perform(post("/api/v1/oauth2/authorize/complete")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_request"))
                .andExpect(jsonPath("$.error_description").exists())
                .andExpect(jsonPath("$.state").value("echo-me-back-please"));
    }

    @Test
    @DisplayName("POST /authorize/complete - RFC 8252 custom-scheme redirectUri (com.example://callback) is NOT rejected by Bean Validation")
    void authorizeComplete_WhenCustomSchemeRedirectUri_ShouldNotBeRejectedByValidation() throws Exception {
        // INVESTIGATION_MASTER_2026-05-07 §wires: the legacy regex hard-coded
        // `^https?://` and rejected the very URI shapes our developer docs
        // advertise (RFC 8252 §7.1 mandates custom schemes for installed
        // mobile apps). The relaxed regex permits any RFC 3986 absolute URI;
        // the per-client allowlist remains the load-bearing security check.
        //
        // Test contract: send com.example://callback. Bean Validation must
        // NOT short-circuit with `redirectUri must be a valid absolute URI`.
        // The downstream client/session validation produces a different
        // failure mode (here we expect either a real client lookup failure or
        // success). Either way, the field-validation error message must NOT
        // be present.
        when(mfaSessionRepository.findBySessionToken("s-token"))
                .thenReturn(java.util.Optional.empty());

        String body = "{" +
                "\"mfaSessionToken\":\"s-token\"," +
                "\"clientId\":\"native-app\"," +
                "\"redirectUri\":\"com.example://callback\"," +
                "\"state\":\"st\"" +
                "}";

        mockMvc.perform(post("/api/v1/oauth2/authorize/complete")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(jsonPath("$.error_description",
                        org.hamcrest.Matchers.not(
                                org.hamcrest.Matchers.containsString("must be a valid absolute URI"))));
    }

    @Test
    @DisplayName("POST /authorize/complete - blank mfaSessionToken returns OAuth2 400 with state echo")
    void authorizeComplete_WhenMfaSessionTokenBlank_ShouldReturn400() throws Exception {
        String body = "{" +
                "\"mfaSessionToken\":\"   \"," +
                "\"clientId\":\"some-client\"," +
                "\"redirectUri\":\"https://example.com/cb\"," +
                "\"state\":\"my-state\"" +
                "}";

        mockMvc.perform(post("/api/v1/oauth2/authorize/complete")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_request"))
                .andExpect(jsonPath("$.error_description").exists())
                .andExpect(jsonPath("$.state").value("my-state"));
    }

    @Test
    @DisplayName("POST /authorize/complete - public client without code_challenge returns 400")
    void authorizeComplete_PublicClientMissingPkce_ShouldReturn400() throws Exception {
        var session = newCompletedMfaSession();
        when(mfaSessionRepository.findBySessionToken("s-token")).thenReturn(java.util.Optional.of(session));

        OAuth2Client publicClient = mock(OAuth2Client.class);
        when(publicClient.isConfidential()).thenReturn(false);
        when(oAuth2Service.validateClient("public-spa", "https://spa.example.com/cb")).thenReturn(publicClient);

        String body = "{" +
                "\"mfaSessionToken\":\"s-token\"," +
                "\"clientId\":\"public-spa\"," +
                "\"redirectUri\":\"https://spa.example.com/cb\"" +
                "}";

        mockMvc.perform(post("/api/v1/oauth2/authorize/complete")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_request"))
                .andExpect(jsonPath("$.error_description",
                        org.hamcrest.Matchers.containsString("code_challenge is required for public clients")));
    }

    @Test
    @DisplayName("POST /authorize/complete - public client with plain PKCE method returns 400")
    void authorizeComplete_PublicClientPlainPkce_ShouldReturn400() throws Exception {
        var session = newCompletedMfaSession();
        when(mfaSessionRepository.findBySessionToken("s-token")).thenReturn(java.util.Optional.of(session));

        OAuth2Client publicClient = mock(OAuth2Client.class);
        when(publicClient.isConfidential()).thenReturn(false);
        when(oAuth2Service.validateClient("public-spa", "https://spa.example.com/cb")).thenReturn(publicClient);

        String body = "{" +
                "\"mfaSessionToken\":\"s-token\"," +
                "\"clientId\":\"public-spa\"," +
                "\"redirectUri\":\"https://spa.example.com/cb\"," +
                "\"codeChallenge\":\"any-challenge\"," +
                "\"codeChallengeMethod\":\"plain\"" +
                "}";

        mockMvc.perform(post("/api/v1/oauth2/authorize/complete")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_request"))
                .andExpect(jsonPath("$.error_description",
                        org.hamcrest.Matchers.containsString("S256")));
    }

    /**
     * Builds an MfaSession stub already marked completed, unexpired. Tests that want to
     * exercise branches after the session/client checks can reuse this helper.
     */
    private com.fivucsas.identity.entity.MfaSession newCompletedMfaSession() {
        com.fivucsas.identity.entity.MfaSession session =
                mock(com.fivucsas.identity.entity.MfaSession.class);
        when(session.isExpired()).thenReturn(false);
        when(session.isCompleted()).thenReturn(true);
        return session;
    }

    @Test
    @DisplayName("POST /authorize/complete - cross-client replay (session bound to A, request for B) returns 400")
    void authorizeComplete_WhenClientIdMismatch_ShouldReturn400() throws Exception {
        com.fivucsas.identity.entity.MfaSession session =
                mock(com.fivucsas.identity.entity.MfaSession.class);
        when(session.isExpired()).thenReturn(false);
        when(session.isCompleted()).thenReturn(true);
        when(session.isConsumed()).thenReturn(false);
        when(session.getClientId()).thenReturn("client-A");

        when(mfaSessionRepository.findBySessionToken("bound-token"))
                .thenReturn(java.util.Optional.of(session));

        // NOTE: oAuth2Service.validateClient is not stubbed — the request must
        // fail at the client_id-mismatch guard BEFORE reaching client validation.
        String body = "{" +
                "\"mfaSessionToken\":\"bound-token\"," +
                "\"clientId\":\"client-B\"," +
                "\"redirectUri\":\"https://b.example.com/cb\"" +
                "}";

        mockMvc.perform(post("/api/v1/oauth2/authorize/complete")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_request"))
                .andExpect(jsonPath("$.error_description",
                        org.hamcrest.Matchers.containsString("bound to a different client_id")));
    }

    // ─── BE-H2 (2026-04-19): GET /authorize authenticated branch hardening ──────

    @Test
    @DisplayName("GET /authorize (authenticated) - public client without PKCE returns 400 [BE-H2]")
    void authorize_AuthenticatedPublicClientWithoutPkce_ShouldReturn400() throws Exception {
        OAuth2Client publicClient = mock(OAuth2Client.class);
        when(publicClient.isConfidential()).thenReturn(false);
        when(publicClient.getClientName()).thenReturn("Public SPA");
        when(oAuth2Service.validateClient("public-spa", "https://spa.example.com/cb")).thenReturn(publicClient);

        org.springframework.security.authentication.UsernamePasswordAuthenticationToken auth =
                new org.springframework.security.authentication.UsernamePasswordAuthenticationToken(
                        "user@example.com", "n/a", java.util.Collections.emptyList());

        mockMvc.perform(get("/api/v1/oauth2/authorize")
                        .principal(auth)
                        .param("client_id", "public-spa")
                        .param("redirect_uri", "https://spa.example.com/cb")
                        .param("response_type", "code"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_request"))
                .andExpect(jsonPath("$.error_description",
                        org.hamcrest.Matchers.containsString("code_challenge is required")));
    }

    @Test
    @DisplayName("GET /authorize (authenticated) - user tenant != client tenant returns 400 [BE-H2]")
    void authorize_AuthenticatedTenantMismatch_ShouldReturn400() throws Exception {
        OAuth2Client client = mock(OAuth2Client.class);
        when(client.isConfidential()).thenReturn(true); // skip PKCE branch
        when(client.getClientName()).thenReturn("Confidential App");

        com.fivucsas.identity.entity.Tenant tenantA = mock(com.fivucsas.identity.entity.Tenant.class);
        com.fivucsas.identity.entity.Tenant tenantB = mock(com.fivucsas.identity.entity.Tenant.class);
        java.util.UUID idA = java.util.UUID.randomUUID();
        java.util.UUID idB = java.util.UUID.randomUUID();
        when(tenantA.getId()).thenReturn(idA);
        when(tenantB.getId()).thenReturn(idB);
        when(client.getTenant()).thenReturn(tenantB);

        com.fivucsas.identity.entity.User user = mock(com.fivucsas.identity.entity.User.class);
        when(user.getTenant()).thenReturn(tenantA);
        when(domainUserRepository.findByEmail("user@tenantA.example.com"))
                .thenReturn(java.util.Optional.of(user));

        when(oAuth2Service.validateClient("tenantB-client", "https://b.example.com/cb")).thenReturn(client);

        org.springframework.security.authentication.UsernamePasswordAuthenticationToken auth =
                new org.springframework.security.authentication.UsernamePasswordAuthenticationToken(
                        "user@tenantA.example.com", "n/a", java.util.Collections.emptyList());

        mockMvc.perform(get("/api/v1/oauth2/authorize")
                        .principal(auth)
                        .param("client_id", "tenantB-client")
                        .param("redirect_uri", "https://b.example.com/cb")
                        .param("response_type", "code"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_request"))
                .andExpect(jsonPath("$.error_description",
                        org.hamcrest.Matchers.containsString("does not belong")));
    }

    @Test
    @DisplayName("POST /token - confidential client missing secret returns 401 invalid_client [BE-M2]")
    void token_ConfidentialClientMissingSecret_ShouldReturn401() throws Exception {
        when(oAuth2Service.exchangeCode(eq("code-x"), eq("confidential-app"),
                eq("https://app.example.com/cb"), isNull(), isNull(), any(), any()))
                .thenThrow(new com.fivucsas.identity.domain.exception.OAuth2Exception(
                        org.springframework.http.HttpStatus.UNAUTHORIZED,
                        "invalid_client",
                        "client_secret required for confidential client"));

        mockMvc.perform(post("/api/v1/oauth2/token")
                        .param("grant_type", "authorization_code")
                        .param("code", "code-x")
                        .param("redirect_uri", "https://app.example.com/cb")
                        .param("client_id", "confidential-app"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_client"))
                .andExpect(jsonPath("$.error_description",
                        org.hamcrest.Matchers.containsString("client_secret required")));
    }

    @Test
    @DisplayName("POST /authorize/complete - already-consumed session returns 400 invalid_request")
    void authorizeComplete_WhenSessionAlreadyConsumed_ShouldReturn400() throws Exception {
        com.fivucsas.identity.entity.MfaSession session =
                mock(com.fivucsas.identity.entity.MfaSession.class);
        when(session.isExpired()).thenReturn(false);
        when(session.isCompleted()).thenReturn(true);
        when(session.isConsumed()).thenReturn(true);

        when(mfaSessionRepository.findBySessionToken("replay-token"))
                .thenReturn(java.util.Optional.of(session));

        String body = "{" +
                "\"mfaSessionToken\":\"replay-token\"," +
                "\"clientId\":\"test-client\"," +
                "\"redirectUri\":\"https://example.com/cb\"" +
                "}";

        mockMvc.perform(post("/api/v1/oauth2/authorize/complete")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_request"))
                .andExpect(jsonPath("$.error_description",
                        org.hamcrest.Matchers.containsString("already used")));
    }

    // ------------------------------------------------------------------
    // Phase D5 — PKCE failure audit logging + per-clientId rate-limit
    // ------------------------------------------------------------------

    @Test
    @DisplayName("Phase D5a — PKCE verifier mismatch writes PKCE_FAILURE audit row")
    void token_WhenPkceVerifierMismatch_ShouldAuditPkceFailure() throws Exception {
        when(oAuth2Service.exchangeCode(anyString(), eq("test-client"), anyString(), any(), any(), any(), any()))
                .thenThrow(new com.fivucsas.identity.domain.exception.PkceVerificationException(
                        "test-client",
                        com.fivucsas.identity.domain.model.PkceFailureReason.VERIFIER_MISMATCH,
                        "Invalid code_verifier (PKCE)"));
        when(rateLimitService.recordAndAllowPkceFailure("test-client")).thenReturn(true);

        mockMvc.perform(post("/api/v1/oauth2/token")
                        .header("X-Forwarded-For", "203.0.113.7")
                        .param("grant_type", "authorization_code")
                        .param("code", "good-code")
                        .param("redirect_uri", "https://example.com/cb")
                        .param("client_id", "test-client")
                        .param("code_verifier", "wrong-verifier"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_grant"));

        // Audit row must carry clientId, IP from X-Forwarded-For, and the
        // VERIFIER_MISMATCH failureReason. Verifier value itself MUST NOT
        // be passed in (test verifies this implicitly — only 3 args exist).
        verify(auditLogPort).logPkceFailure(
                eq("test-client"), eq("203.0.113.7"), eq("VERIFIER_MISMATCH"));
    }

    @Test
    @DisplayName("Phase D5a — code reuse (consume twice) writes PKCE_FAILURE audit row")
    void token_WhenCodeReused_ShouldAuditPkceFailure() throws Exception {
        // Simulate a second /token call with a code that was already consumed:
        // OAuth2Service throws PkceVerificationException(CODE_NOT_FOUND, …)
        // because Redis returned null on the second lookup.
        when(oAuth2Service.exchangeCode(anyString(), eq("test-client"), anyString(), any(), any(), any(), any()))
                .thenThrow(new com.fivucsas.identity.domain.exception.PkceVerificationException(
                        "test-client",
                        com.fivucsas.identity.domain.model.PkceFailureReason.CODE_NOT_FOUND,
                        "Invalid or expired authorization code"));
        when(rateLimitService.recordAndAllowPkceFailure("test-client")).thenReturn(true);

        mockMvc.perform(post("/api/v1/oauth2/token")
                        .param("grant_type", "authorization_code")
                        .param("code", "already-consumed-code")
                        .param("redirect_uri", "https://example.com/cb")
                        .param("client_id", "test-client")
                        .param("code_verifier", "any-verifier"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_grant"));

        verify(auditLogPort).logPkceFailure(
                eq("test-client"), any(), eq("CODE_NOT_FOUND"));
    }

    @Test
    @DisplayName("Phase D5b — repeated PKCE failures from one clientId return 429 with Retry-After")
    void token_WhenPkceFailureBudgetExhausted_ShouldReturn429() throws Exception {
        when(oAuth2Service.exchangeCode(anyString(), eq("hot-client"), anyString(), any(), any(), any(), any()))
                .thenThrow(new com.fivucsas.identity.domain.exception.PkceVerificationException(
                        "hot-client",
                        com.fivucsas.identity.domain.model.PkceFailureReason.VERIFIER_MISMATCH,
                        "Invalid code_verifier (PKCE)"));
        // Budget exhausted on this attempt — recordAndAllowPkceFailure returns false.
        when(rateLimitService.recordAndAllowPkceFailure("hot-client")).thenReturn(false);
        when(rateLimitService.getSecondsUntilRefill(
                eq("hot-client"),
                eq(RateLimitService.RateLimitType.PKCE_FAILURE))).thenReturn(120L);

        mockMvc.perform(post("/api/v1/oauth2/token")
                        .param("grant_type", "authorization_code")
                        .param("code", "any-code")
                        .param("redirect_uri", "https://example.com/cb")
                        .param("client_id", "hot-client")
                        .param("code_verifier", "wrong"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", "120"))
                .andExpect(jsonPath("$.error").value("invalid_grant"));

        // Audit row STILL written even when rate-limited — SOC needs to see
        // the full attack pattern, not just the first 30 attempts.
        verify(auditLogPort).logPkceFailure(
                eq("hot-client"), any(), eq("VERIFIER_MISMATCH"));
    }
}
