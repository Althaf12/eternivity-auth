package com.eternivity.auth.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerMapping;

import java.io.IOException;
import java.util.UUID;

/**
 * Gives every request an ID, which each line logged during it carries and the answer has as X-Request-Id, and logs
 * one line for a request that failed or was slow. It names the address's pattern, such as /api/tasks/{id}, never the
 * address itself: that may hold a token. Runs inside the security filters, so it knows who is signed in.
 */
@Component
public class RequestLogFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(RequestLogFilter.class);
    /** Used in logging.pattern.correlation. The brackets are part of the value, so that other lines don't show empty ones. */
    private static final String LABEL = "requestLabel";
    private static final long SLOW_MILLIS = 3000;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String id = UUID.randomUUID().toString().substring(0, 8);
        long start = System.nanoTime();
        MDC.put(LABEL, "[" + id + "] ");
        response.setHeader("X-Request-Id", id);
        try {
            chain.doFilter(request, response);
            report(request, response.getStatus(), start, "");
        } catch (ServletException | IOException | RuntimeException ex) {
            Throwable cause = ex instanceof ServletException && ex.getCause() != null ? ex.getCause() : ex;
            report(request, 500, start, ", " + cause.getClass().getSimpleName());
            throw ex;
        } finally {
            MDC.remove(LABEL);
        }
    }

    private void report(HttpServletRequest request, int status, long start, String cause) {
        Object pattern = request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
        boolean known = pattern != null && !"/**".equals(pattern.toString());
        long millis = (System.nanoTime() - start) / 1_000_000;
        // Not signed in is an everyday answer, and unknown addresses are mostly robots looking around
        boolean refused = status >= 400 && status < 500 && status != 401 && known;
        if (status < 500 && !refused && millis < SLOW_MILLIS) return;

        String line = "{} {} answered {} in {} ms, user {}{}";
        Object[] values = {request.getMethod(), known ? pattern : "(unknown address)", status, millis, user(), cause};
        if (status >= 500) log.error(line, values);
        else if (millis >= SLOW_MILLIS) log.warn(line, values);
        else log.info(line, values);
    }

    private static String user() {
        Authentication signIn = SecurityContextHolder.getContext().getAuthentication();
        return signIn == null || signIn instanceof AnonymousAuthenticationToken ? "none" : signIn.getName();
    }
}
