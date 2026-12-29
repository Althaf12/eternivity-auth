package com.eternivity.auth.config;

import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.slf4j.MDC;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.servlet.HandlerMapping;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@ExtendWith(OutputCaptureExtension.class)
class RequestLogFilterTest {

    private final RequestLogFilter filter = new RequestLogFilter();

    @AfterEach
    void signOut() {
        SecurityContextHolder.clearContext();
    }

    private MockHttpServletResponse request(String pattern, FilterChain chain) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/things/secret-token");
        request.setQueryString("search=private");
        if (pattern != null) request.setAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE, pattern);
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, chain);
        return response;
    }

    private static FilterChain answering(int status) {
        return (request, response) -> ((jakarta.servlet.http.HttpServletResponse) response).setStatus(status);
    }

    @Test
    void logsAFailedRequestWithoutItsAddressOrQuery(CapturedOutput output) throws Exception {
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken("user-1", null, List.of()));
        String[] during = {null};
        MockHttpServletResponse response = request("/api/things/{token}", (request, answer) -> {
            during[0] = MDC.get("requestLabel");
            ((jakarta.servlet.http.HttpServletResponse) answer).setStatus(503);
        });
        assertThat(output).contains("ERROR", "GET /api/things/{token} answered 503 in ", "user user-1")
                .doesNotContain("secret-token").doesNotContain("private");
        assertThat(during[0]).isEqualTo("[" + response.getHeader("X-Request-Id") + "] ");
        assertThat(MDC.get("requestLabel")).isNull();
    }

    @Test
    void logsARefusedRequestButNotEverydayAnswers(CapturedOutput output) throws Exception {
        request("/api/things/{token}", answering(409));
        assertThat(output).contains("answered 409", "user none");
        request("/api/things/{token}", answering(200));
        request("/api/things/{token}", answering(401));
        request("/**", answering(404));
        request(null, answering(404));
        assertThat(output.getOut().split("answered", -1)).hasSize(2);
    }

    @Test
    void logsAnErrorNobodyCaught(CapturedOutput output) {
        assertThatThrownBy(() -> request("/api/things/{token}", (request, response) -> { throw new IllegalStateException("details"); }))
                .isInstanceOf(IllegalStateException.class);
        assertThat(output).contains("answered 500", "IllegalStateException");
    }
}
