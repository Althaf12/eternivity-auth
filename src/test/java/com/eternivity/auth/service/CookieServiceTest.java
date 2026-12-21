package com.eternivity.auth.service;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class CookieServiceTest {

    private CookieService service() {
        CookieService s = new CookieService();
        ReflectionTestUtils.setField(s, "accessTokenExpirationMs", 900_000L);
        ReflectionTestUtils.setField(s, "refreshTokenExpirationMs", 604_800_000L);
        ReflectionTestUtils.setField(s, "cookieDomain", ".eternivity.com");
        ReflectionTestUtils.setField(s, "secureCookie", true);
        return s;
    }

    @Test
    void accessCookieStaysDomainWideButLax() {
        MockHttpServletResponse res = new MockHttpServletResponse();
        service().addAccessTokenCookie(res, "a");
        Cookie c = res.getCookie(CookieService.ACCESS_TOKEN_COOKIE);
        assertEquals("eternivity.com", c.getDomain().replaceFirst("^\\.", ""));
        assertEquals("/", c.getPath());
        assertTrue(c.getSecure());
        assertTrue(c.isHttpOnly());
        assertEquals("Lax", c.getAttribute("SameSite"));
    }

    @Test
    void refreshCookieIsHostOnlyOnAuthPathAndLegacyOneIsCleared() {
        MockHttpServletResponse res = new MockHttpServletResponse();
        service().addRefreshTokenCookie(res, "r");
        List<Cookie> refresh = Arrays.stream(res.getCookies())
                .filter(c -> c.getName().equals(CookieService.REFRESH_TOKEN_COOKIE)).toList();
        assertEquals(2, refresh.size());

        Cookie current = refresh.get(0);
        assertEquals("r", current.getValue());
        assertNull(current.getDomain());
        assertEquals("/api/auth", current.getPath());
        assertEquals("Lax", current.getAttribute("SameSite"));
        assertTrue(current.getMaxAge() > 0);

        Cookie legacy = refresh.get(1);
        assertEquals("", legacy.getValue());
        assertEquals("/", legacy.getPath());
        assertNotNull(legacy.getDomain());
        assertEquals(0, legacy.getMaxAge());
    }

    @Test
    void signOutClearsEveryCookie() {
        MockHttpServletResponse res = new MockHttpServletResponse();
        service().clearAuthCookies(res);
        assertEquals(3, res.getCookies().length);
        assertTrue(Arrays.stream(res.getCookies()).allMatch(c -> c.getMaxAge() == 0));
    }
}
