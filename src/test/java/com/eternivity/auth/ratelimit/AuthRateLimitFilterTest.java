package com.eternivity.auth.ratelimit;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Audit H4 (limits per address) and M15 (whose address).
 */
class AuthRateLimitFilterTest {

    @Test
    void cloudflareHeaderIsTrustedOnlyFromTheLocalTunnel() {
        MockHttpServletRequest tunnel = new MockHttpServletRequest();
        tunnel.setRemoteAddr("127.0.0.1");
        tunnel.addHeader("CF-Connecting-IP", "203.0.113.7");
        assertThat(ClientAddress.of(tunnel)).isEqualTo("203.0.113.7");

        MockHttpServletRequest lan = new MockHttpServletRequest();
        lan.setRemoteAddr("192.168.0.50");
        lan.addHeader("CF-Connecting-IP", "203.0.113.7");
        assertThat(ClientAddress.of(lan)).isEqualTo("192.168.0.50");
    }

    @Test
    void signInIsLimitedPerAddressAndOtherPathsAreNot() throws Exception {
        AuthRateLimitFilter filter = new AuthRateLimitFilter();
        for (int i = 0; i < 20; i++) {
            assertThat(run(filter, "/api/auth/login", "198.51.100.1")).isEqualTo(200);
        }
        assertThat(run(filter, "/api/auth/login", "198.51.100.1")).isEqualTo(429);
        assertThat(run(filter, "/api/auth/login", "198.51.100.2")).isEqualTo(200);
        assertThat(run(filter, "/api/auth/me", "198.51.100.1")).isEqualTo(200);
    }

    private static int run(AuthRateLimitFilter filter, String path, String address) throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", path);
        req.setRemoteAddr("127.0.0.1");
        req.addHeader("CF-Connecting-IP", address);
        MockHttpServletResponse res = new MockHttpServletResponse();
        filter.doFilter(req, res, new MockFilterChain());
        return res.getStatus();
    }
}
