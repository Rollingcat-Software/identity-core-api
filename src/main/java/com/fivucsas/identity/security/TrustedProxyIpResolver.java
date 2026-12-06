package com.fivucsas.identity.security;

import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/**
 * Single source of truth for "who is the client?" used by every per-IP
 * rate-limit bucket and audit record.
 *
 * <p><b>Why this exists (audit K4, 2026-11-30).</b> Every call site used to
 * trust the left-most {@code X-Forwarded-For} (XFF) token unconditionally, so
 * an attacker could send a random XFF on each request and get a fresh
 * rate-limit bucket forever — the login (10 / 5 min) and MFA-step (30 / min)
 * limits were effectively absent.</p>
 *
 * <p><b>Rule.</b></p>
 * <ol>
 *   <li>If the TCP peer ({@link HttpServletRequest#getRemoteAddr()}) is NOT in
 *       the configured trusted-proxy CIDRs, XFF is ignored entirely and the
 *       peer address is returned. A client cannot name its own bucket.</li>
 *   <li>Otherwise XFF is walked from right to left and the first hop that is
 *       not itself a trusted proxy is returned ("right-most untrusted hop").
 *       This is the only entry a trusted proxy can be relied on to have
 *       appended; everything to its left is client-controlled.</li>
 *   <li>Trusted peer without XFF → the peer address. All hops trusted (or
 *       unparseable) → the left-most usable hop, else the peer.</li>
 * </ol>
 *
 * <p>Configured via {@code app.security.trusted-proxies} (comma-separated
 * CIDRs, env {@code APP_SECURITY_TRUSTED_PROXIES}). The default is loopback
 * only, which is correct for local runs and tests; production declares the
 * Docker bridge pool where Traefik lives.</p>
 */
@Component
@Slf4j
public class TrustedProxyIpResolver {

    public static final String X_FORWARDED_FOR = "X-Forwarded-For";

    /** Defensive bound: XFF is attacker-controlled, never walk an unbounded list. */
    private static final int MAX_FORWARDED_HOPS = 32;
    private static final int MAX_TOKEN_LENGTH = 64;

    /** At most one "untrusted peer sent XFF" WARN per peer per interval. */
    private static final long UNTRUSTED_XFF_WARN_INTERVAL_MS = TimeUnit.HOURS.toMillis(1);
    /** Bound on the WARN de-duplication map: unique peers are attacker-chosen. */
    private static final int MAX_UNTRUSTED_XFF_WARN_ENTRIES = 1024;

    private final List<Subnet> trustedProxies;
    private final ConcurrentHashMap<String, Long> untrustedXffWarnedAt = new ConcurrentHashMap<>();

    public TrustedProxyIpResolver(
            @Value("${app.security.trusted-proxies:127.0.0.1/32,::1/128}") String trustedProxies) {
        this.trustedProxies = parseSubnets(trustedProxies);
        if (this.trustedProxies.isEmpty()) {
            log.warn("app.security.trusted-proxies contains no valid CIDR — "
                    + "X-Forwarded-For will be ignored for every request");
        }
    }

    /** Resolve the real client IP for {@code request} (null-safe). */
    public String resolve(HttpServletRequest request) {
        if (request == null) {
            return null;
        }
        return resolve(request.getRemoteAddr(), request.getHeader(X_FORWARDED_FOR));
    }

    /** Testable core: resolve the client IP from the TCP peer and raw XFF header. */
    public String resolve(String remoteAddr, String forwardedFor) {
        String peer = normalize(remoteAddr);
        if (peer == null) {
            // Unparseable remote address: nothing safer to return than it.
            return remoteAddr;
        }
        if (!isTrusted(peer)) {
            // Direct (or non-proxy) connection — the header is client-controlled noise.
            if (forwardedFor != null && !forwardedFor.isBlank()) {
                warnUntrustedForwardedFor(peer, forwardedFor);
            }
            return peer;
        }
        if (forwardedFor == null || forwardedFor.isBlank()) {
            return peer;
        }

        String[] hops = forwardedFor.split(",");
        String fallback = peer;
        int inspected = 0;
        for (int i = hops.length - 1; i >= 0 && inspected < MAX_FORWARDED_HOPS; i--, inspected++) {
            String hop = normalize(hops[i]);
            if (hop == null) {
                continue; // "unknown" / garbage: not a usable bucket key
            }
            fallback = hop;
            if (!isTrusted(hop)) {
                return hop;
            }
        }
        return fallback;
    }

    /**
     * WARN once per peer per hour when a non-proxy sends XFF. It is either a
     * misconfigured proxy (fix the trusted-proxies list) or an attacker trying
     * to pick its own rate-limit bucket; both deserve an operator signal, but
     * a per-request log line would let the attacker flood the log. The header
     * CONTENT is never logged (attacker-controlled, log-injection risk).
     */
    private void warnUntrustedForwardedFor(String peer, String forwardedFor) {
        long now = System.currentTimeMillis();
        if (untrustedXffWarnedAt.size() >= MAX_UNTRUSTED_XFF_WARN_ENTRIES) {
            // Drop the whole de-dup state rather than grow; worst case a peer
            // is re-warned early, which is harmless.
            untrustedXffWarnedAt.clear();
        }
        Long previous = untrustedXffWarnedAt.putIfAbsent(peer, now);
        if (previous != null
                && (now - previous < UNTRUSTED_XFF_WARN_INTERVAL_MS
                    || !untrustedXffWarnedAt.replace(peer, previous, now))) {
            return;
        }
        log.warn("Ignoring X-Forwarded-For from untrusted peer {} ({} advertised hop(s)); "
                        + "the peer address is used as the rate-limit/audit key. Add the peer's "
                        + "network to app.security.trusted-proxies if it really is a proxy.",
                peer, countForwardedHops(forwardedFor));
    }

    private static int countForwardedHops(String forwardedFor) {
        int hops = 1;
        for (int i = 0; i < forwardedFor.length() && hops < MAX_FORWARDED_HOPS; i++) {
            if (forwardedFor.charAt(i) == ',') {
                hops++;
            }
        }
        return hops;
    }

    private boolean isTrusted(String ip) {
        byte[] bytes = toBytes(ip);
        if (bytes == null) {
            return false;
        }
        for (Subnet subnet : trustedProxies) {
            if (subnet.matches(bytes)) {
                return true;
            }
        }
        return false;
    }

    // --- parsing helpers -------------------------------------------------

    private static List<Subnet> parseSubnets(String config) {
        List<Subnet> subnets = new ArrayList<>();
        if (config == null) {
            return subnets;
        }
        for (String raw : config.split(",")) {
            String entry = raw.trim();
            if (entry.isEmpty()) {
                continue;
            }
            try {
                String[] parts = entry.split("/", -1);
                if (parts.length > 2) {
                    throw new IllegalArgumentException("expected <address> or <address>/<prefix>");
                }
                String address = parts[0].trim();
                if (!isIpLiteral(address)) {
                    throw new IllegalArgumentException("not an IP literal: " + address);
                }
                byte[] network = toBytes(address);
                if (network == null) {
                    throw new IllegalArgumentException("not an IP literal: " + address);
                }
                int prefixBits = parts.length == 2
                        ? Integer.parseInt(parts[1].trim())
                        : network.length * 8;
                if (prefixBits < 0 || prefixBits > network.length * 8) {
                    throw new IllegalArgumentException("prefix out of range: " + entry);
                }
                subnets.add(new Subnet(network, prefixBits));
            } catch (RuntimeException ex) {
                log.warn("Ignoring invalid app.security.trusted-proxies entry '{}': {}",
                        entry, ex.getMessage());
            }
        }
        return subnets;
    }

    /**
     * Normalize one XFF token (or a remote address) to a bare IP literal:
     * trims, strips quotes, {@code [v6]:port} / {@code v4:port} ports and IPv6
     * zone ids, then rejects anything that is not a numeric IP. Rejecting
     * hostnames matters: parsing must never trigger a DNS lookup on
     * attacker-controlled input.
     */
    static String normalize(String raw) {
        if (raw == null) {
            return null;
        }
        String value = raw.trim();
        if (value.isEmpty() || value.length() > MAX_TOKEN_LENGTH) {
            return null;
        }
        if (value.length() > 1 && value.startsWith("\"") && value.endsWith("\"")) {
            value = value.substring(1, value.length() - 1).trim();
        }
        if (value.startsWith("[")) {
            int end = value.indexOf(']');
            if (end > 1) {
                value = value.substring(1, end);
            }
        } else {
            int firstColon = value.indexOf(':');
            if (firstColon > 0 && value.indexOf(':', firstColon + 1) < 0) {
                value = value.substring(0, firstColon); // IPv4:port
            }
        }
        int zone = value.indexOf('%');
        if (zone > 0) {
            value = value.substring(0, zone);
        }
        if (!isIpLiteral(value)) {
            return null;
        }
        return value.toLowerCase(Locale.ROOT);
    }

    private static boolean isIpLiteral(String value) {
        if (value == null || value.isEmpty()) {
            return false;
        }
        boolean hasDot = false;
        boolean hasColon = false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '.') {
                hasDot = true;
            } else if (c == ':') {
                hasColon = true;
            } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
                return false;
            }
        }
        if (hasDot && !hasColon) {
            // IPv4 literal: digits and dots only. "dead.beef" would otherwise reach
            // InetAddress.getByName and trigger a DNS lookup on attacker input.
            for (int i = 0; i < value.length(); i++) {
                char c = value.charAt(i);
                if (c != '.' && (c < '0' || c > '9')) {
                    return false;
                }
            }
        }
        return hasDot || hasColon;
    }

    private static byte[] toBytes(String ip) {
        try {
            return unmapIpv4(InetAddress.getByName(ip).getAddress());
        } catch (UnknownHostException | RuntimeException ex) {
            return null;
        }
    }

    /** Linux dual-stack sockets may present IPv4 peers as IPv4-mapped IPv6. */
    private static byte[] unmapIpv4(byte[] address) {
        if (address.length != 16) {
            return address;
        }
        for (int i = 0; i < 10; i++) {
            if (address[i] != 0) {
                return address;
            }
        }
        if ((address[10] & 0xFF) != 0xFF || (address[11] & 0xFF) != 0xFF) {
            return address;
        }
        byte[] v4 = new byte[4];
        System.arraycopy(address, 12, v4, 0, 4);
        return v4;
    }

    private record Subnet(byte[] network, int prefixBits) {
        boolean matches(byte[] candidate) {
            if (candidate.length != network.length) {
                return false;
            }
            int fullBytes = prefixBits / 8;
            int remainder = prefixBits % 8;
            for (int i = 0; i < fullBytes; i++) {
                if (candidate[i] != network[i]) {
                    return false;
                }
            }
            if (remainder == 0) {
                return true;
            }
            int mask = 0xFF << (8 - remainder);
            return (candidate[fullBytes] & mask) == (network[fullBytes] & mask);
        }
    }
}