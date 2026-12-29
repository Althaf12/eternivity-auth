package com.eternivity.auth.ratelimit;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

/**
 * Limits sign-in related requests per visitor address (audit H4). Each group of endpoints has
 * its own budget, set well above what a person needs and well below what guessing needs.
 */
@Component
public class AuthRateLimitFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(AuthRateLimitFilter.class);
    private static final long MINUTE = 60_000L;

    private record Rule(String name, List<String> paths, RateLimiter limiter) {
    }

    private final List<Rule> rules = List.of(
            new Rule("sign-in", List.of("/api/auth/login", "/api/auth/google", "/api/auth/mfa/verify",
                    "/api/auth/deletion", "/api/auth/deletion/cancel"),
                    new RateLimiter(20, 5 * MINUTE)),
            new Rule("register", List.of("/api/auth/register"), new RateLimiter(10, 60 * MINUTE)),
            new Rule("sign-up code", List.of("/api/auth/register/verify"), new RateLimiter(30, 15 * MINUTE)),
            new Rule("sign-up mail", List.of("/api/auth/register/resend"), new RateLimiter(10, 60 * MINUTE)),
            new Rule("reset-mail", List.of("/api/auth/forgot-password", "/api/auth/password-reset"),
                    new RateLimiter(5, 15 * MINUTE)),
            new Rule("reset", List.of("/api/auth/reset-password"), new RateLimiter(10, 15 * MINUTE)),
            new Rule("refresh", List.of("/api/auth/refresh"), new RateLimiter(120, 5 * MINUTE)),
            new Rule("account", List.of("/api/auth/set-password", "/api/auth/mfa/setup",
                    "/api/auth/mfa/enable", "/api/auth/mfa/disable"), new RateLimiter(20, 60 * MINUTE))
    );

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if ("POST".equals(request.getMethod())) {
            String path = request.getRequestURI();
            for (Rule rule : rules) {
                if (rule.paths().contains(path)) {
                    String client = ClientAddress.of(request);
                    if (!rule.limiter().tryAcquire(rule.name() + "|" + client)) {
                        log.warn("Rate limit '{}' reached for {}", rule.name(), client);
                        response.setStatus(429);
                        response.setHeader("Retry-After", "300");
                        response.setContentType("application/json");
                        response.getWriter().write("{\"message\":\"Too many attempts. Please wait a few minutes and try again.\"}");
                        return;
                    }
                    break;
                }
            }
        }
        chain.doFilter(request, response);
    }
}
