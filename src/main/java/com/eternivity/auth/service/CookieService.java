package com.eternivity.auth.service;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class CookieService {

    public static final String ACCESS_TOKEN_COOKIE = "access_token";
    public static final String REFRESH_TOKEN_COOKIE = "refresh_token";
    public static final String REFRESH_COOKIE_PATH = "/api/auth";

    @Value("${jwt.access-token.expiration}")
    private long accessTokenExpirationMs;  // value is in milliseconds

    @Value("${jwt.refresh-token.expiration}")
    private long refreshTokenExpirationMs; // value is in milliseconds

    @Value("${app.cookie.domain}")
    private String cookieDomain;

    @Value("${app.cookie.secure}")
    private boolean secureCookie;

    /**
     * Creates and adds access token cookie to response
     */
    public void addAccessTokenCookie(HttpServletResponse response, String accessToken) {
        int maxAgeSeconds = (int) (accessTokenExpirationMs / 1000);
        Cookie cookie = createCookie(ACCESS_TOKEN_COOKIE, accessToken, maxAgeSeconds);
        response.addCookie(cookie);
    }

    /**
     * The refresh token is only ever needed by auth itself, so it goes only to this host and only
     * to /api/auth, never to the other *.eternivity.com sites. The domain-wide cookie that older
     * versions set is removed at the same time.
     */
    public void addRefreshTokenCookie(HttpServletResponse response, String refreshToken) {
        int maxAgeSeconds = (int) (refreshTokenExpirationMs / 1000);
        response.addCookie(refreshCookie(refreshToken, maxAgeSeconds));
        clearLegacyRefreshCookie(response);
    }

    /**
     * Clears both access and refresh token cookies, including the legacy domain-wide one
     */
    public void clearAuthCookies(HttpServletResponse response) {
        response.addCookie(createCookie(ACCESS_TOKEN_COOKIE, "", 0));
        response.addCookie(refreshCookie("", 0));
        clearLegacyRefreshCookie(response);
    }

    private Cookie refreshCookie(String value, int maxAge) {
        Cookie cookie = new Cookie(REFRESH_TOKEN_COOKIE, value);
        cookie.setHttpOnly(true);
        cookie.setSecure(secureCookie);
        cookie.setPath(REFRESH_COOKIE_PATH);
        cookie.setMaxAge(maxAge);
        cookie.setAttribute("SameSite", "Lax");
        return cookie;
    }

    private void clearLegacyRefreshCookie(HttpServletResponse response) {
        response.addCookie(createCookie(REFRESH_TOKEN_COOKIE, "", 0));
    }

    /**
     * Creates a secure HttpOnly cookie with SameSite for cross-subdomain SSO
     */
    private Cookie createCookie(String name, String value, int maxAge) {
        Cookie cookie = new Cookie(name, value);
        cookie.setHttpOnly(true);
        cookie.setSecure(secureCookie);
        cookie.setPath("/");
        cookie.setMaxAge(maxAge);

        // Only set domain if it's not empty (empty means localhost)
        if (cookieDomain != null && !cookieDomain.isEmpty()) {
            cookie.setDomain(cookieDomain);
        }

        // Lax, not None: every app is a subdomain of the same site, so sign-in still works across
        // them, but other websites can no longer send requests that carry the session (audit M1)
        cookie.setAttribute("SameSite", "Lax");
        return cookie;
    }
}

