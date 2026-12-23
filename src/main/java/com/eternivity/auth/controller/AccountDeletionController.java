package com.eternivity.auth.controller;

import com.eternivity.auth.dto.AccountDeletionRequest;
import com.eternivity.auth.exception.MfaException;
import com.eternivity.auth.exception.OAuthAuthenticationException;
import com.eternivity.auth.exception.TooManyAttemptsException;
import com.eternivity.auth.service.AccountDeletionService;
import com.eternivity.auth.service.CookieService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.UUID;

/** Deleting your account in every app, and changing your mind while there is time. */
@RestController
@RequestMapping("/api/auth/deletion")
public class AccountDeletionController {

    public record CancelRequest(String closingToken) {
    }

    private final AccountDeletionService deletions;
    private final CookieService cookieService;

    public AccountDeletionController(AccountDeletionService deletions, CookieService cookieService) {
        this.deletions = deletions;
        this.cookieService = cookieService;
    }

    @PostMapping
    public ResponseEntity<?> request(@AuthenticationPrincipal UUID userId, @RequestBody AccountDeletionRequest proof,
                                     HttpServletResponse response) {
        if (!deletions.isAvailable()) {
            return message(HttpStatus.SERVICE_UNAVAILABLE,
                    "Deleting accounts is not available right now. Please try again later or write to privacy@eternivity.com.");
        }
        try {
            String eraseOn = deletions.request(userId, proof).toString();
            cookieService.clearAuthCookies(response);
            return ResponseEntity.ok(Map.of("eraseOn", eraseOn));
        } catch (TooManyAttemptsException e) {
            return message(HttpStatus.TOO_MANY_REQUESTS, e.getMessage());
        } catch (MfaException | OAuthAuthenticationException e) {
            return message(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/cancel")
    public ResponseEntity<?> cancel(@RequestBody CancelRequest request, HttpServletRequest httpRequest,
                                    HttpServletResponse response) {
        return deletions.cancel(request.closingToken(), httpRequest.getHeader("User-Agent"))
                .<ResponseEntity<?>>map(tokens -> {
                    cookieService.addAccessTokenCookie(response, tokens.getAccessToken());
                    cookieService.addRefreshTokenCookie(response, tokens.getRefreshToken());
                    return message(HttpStatus.OK, "Your account is kept");
                })
                .orElseGet(() -> message(HttpStatus.CONFLICT,
                        "This took too long or can no longer be undone. Sign in again to check."));
    }

    private static ResponseEntity<Map<String, String>> message(HttpStatus status, String text) {
        return ResponseEntity.status(status).body(Map.of("message", text));
    }
}
