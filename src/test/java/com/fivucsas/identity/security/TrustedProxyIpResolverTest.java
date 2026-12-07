package com.fivucsas.identity.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * K4 (audit 2026-11-30): per-IP rate limits keyed on the client-set
 * {@code X-Forwarded-For}. The resolver is the single gate: XFF is honored
 * only from a configured trusted proxy, and then only the right-most
 * untrusted hop is used.
 */
@DisplayName("TrustedProxyIpResolver — K4 X-Forwarded-For trust boundary")
class TrustedProxyIpResolverTest {

    private static final String PROD_LIKE = "172.16.0.0/12,127.0.0.1/32,::1/128";

    @Test
    @DisplayName("XFF from an untrusted peer is ignored — spoofed values map to the same bucket")
    void untrustedPeer_IgnoresXff() {
        TrustedProxyIpResolver resolver = new TrustedProxyIpResolver(PROD_LIKE);

        assertThat(resolver.resolve("203.0.113.9", "1.2.3.4")).isEqualTo("203.0.113.9");
        assertThat(resolver.resolve("203.0.113.9", "5.6.7.8")).isEqualTo("203.0.113.9");
        assertThat(resolver.resolve("203.0.113.9", "unknown"))
                .as("even a garbage XFF must not change the bucket")
                .isEqualTo("203.0.113.9");
    }

    @Test
    @DisplayName("Trusted proxy chain yields the real client IP (right-most untrusted hop)")
    void trustedProxy_YieldsRealClient() {
        TrustedProxyIpResolver resolver = new TrustedProxyIpResolver(PROD_LIKE);

        assertThat(resolver.resolve("172.18.0.2", "198.51.100.7")).isEqualTo("198.51.100.7");
        // Attacker-controlled prefix + the hop Traefik appended: the right-most
        // untrusted hop wins, so random prefixes cannot rotate the bucket.
        assertThat(resolver.resolve("172.18.0.2", "1.1.1.1, 2.2.2.2, 198.51.100.7"))
                .isEqualTo("198.51.100.7");
    }

    @Test
    @DisplayName("Right-most trusted proxies are skipped to find the first untrusted hop")
    void trustedProxyChain_SkipsTrustedHops() {
        TrustedProxyIpResolver resolver = new TrustedProxyIpResolver("10.0.0.0/8,172.16.0.0/12");

        assertThat(resolver.resolve("172.18.0.2", "198.51.100.7, 10.1.2.3"))
                .isEqualTo("198.51.100.7");
    }

    @Test
    @DisplayName("Hostname-like hops are never treated as IPs (no DNS lookup on attacker input)")
    void hostnameLikeHop_IsRejected() {
        TrustedProxyIpResolver resolver = new TrustedProxyIpResolver(PROD_LIKE);

        assertThat(TrustedProxyIpResolver.normalize("dead.beef")).isNull();
        assertThat(TrustedProxyIpResolver.normalize("cafe.example")).isNull();
        assertThat(resolver.resolve("172.18.0.2", "dead.beef")).isEqualTo("172.18.0.2");
    }

    @Test
    @DisplayName("Trusted peer without XFF, or with all-trusted hops, resolves to an address")
    void trustedProxy_NoUsableHop() {
        TrustedProxyIpResolver resolver = new TrustedProxyIpResolver(PROD_LIKE);

        assertThat(resolver.resolve("172.18.0.2", null)).isEqualTo("172.18.0.2");
        assertThat(resolver.resolve("172.18.0.2", "172.19.0.3, 172.20.0.4"))
                .as("all hops are trusted proxies — fail back to the left-most hop")
                .isEqualTo("172.19.0.3");
    }

    @Test
    @DisplayName("Default configuration trusts loopback only")
    void defaultConfig_TrustsLoopbackOnly() {
        TrustedProxyIpResolver resolver = new TrustedProxyIpResolver("127.0.0.1/32,::1/128");

        assertThat(resolver.resolve("127.0.0.1", "198.51.100.7")).isEqualTo("198.51.100.7");
        assertThat(resolver.resolve("10.0.0.5", "198.51.100.7")).isEqualTo("10.0.0.5");
    }

    @Test
    @DisplayName("IPv6 peers and hops are matched by CIDR; ports/brackets are stripped")
    void ipv6Support() {
        TrustedProxyIpResolver resolver = new TrustedProxyIpResolver("fd00::/8");

        assertThat(resolver.resolve("fd00::1", "2001:db8::5")).isEqualTo("2001:db8::5");
        assertThat(resolver.resolve("fd00::1", "[2001:db8::5]:443")).isEqualTo("2001:db8::5");
        assertThat(resolver.resolve("2001:db8::9", "1.2.3.4")).isEqualTo("2001:db8::9");
    }

    @Test
    @DisplayName("Request-based resolution reads remoteAddr and X-Forwarded-For")
    void resolvesFromRequest() {
        TrustedProxyIpResolver resolver = new TrustedProxyIpResolver(PROD_LIKE);

        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setRemoteAddr("172.18.0.2");
        req.addHeader("X-Forwarded-For", "6.6.6.6, 198.51.100.7");
        assertThat(resolver.resolve(req)).isEqualTo("198.51.100.7");

        assertThat(resolver.resolve((jakarta.servlet.http.HttpServletRequest) null)).isNull();
    }

    @Test
    @DisplayName("Invalid CIDR entries are skipped, not fatal")
    void invalidCidrEntry_IsSkipped() {
        TrustedProxyIpResolver resolver = new TrustedProxyIpResolver("not-a-cidr, 172.18.0.0/16");

        assertThat(resolver.resolve("172.18.0.2", "198.51.100.7")).isEqualTo("198.51.100.7");
    }
}