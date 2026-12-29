package com.eternivity.auth.service;

import com.eternivity.auth.dto.LoginRequest;
import com.eternivity.auth.entity.User;
import com.eternivity.auth.exception.InvalidCredentialsException;
import com.eternivity.auth.exception.TooManyAttemptsException;
import com.eternivity.auth.repository.OAuthAccountRepository;
import com.eternivity.auth.repository.RefreshTokenRepository;
import com.eternivity.auth.repository.UserRepository;
import com.eternivity.auth.repository.UserSubscriptionRepository;
import com.eternivity.auth.security.JwtTokenProvider;
import com.eternivity.auth.security.Roles;
import com.eternivity.auth.security.PasswordRules;
import com.eternivity.auth.exception.BadRequestException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Audit H4 (guessing), M6 (who is registered) and L1 (password rules).
 */
class LoginProtectionTest {

    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(4);
    private final UserRepository users = mock(UserRepository.class);
    private AuthService auth;

    @BeforeEach
    void setUp() {
        auth = new AuthService(users, mock(UserSubscriptionRepository.class), mock(RefreshTokenRepository.class),
                mock(OAuthAccountRepository.class), encoder, mock(JwtTokenProvider.class), mock(UserSubscriptionService.class),
                mock(AccountDeletionStore.class), new Roles(""));
        User user = new User();
        user.setUserId(UUID.randomUUID());
        user.setUsername("alex");
        user.setPasswordHash(encoder.encode("correct horse"));
        when(users.findByUsername("alex")).thenReturn(Optional.of(user));
        when(users.findByUsername("nobody")).thenReturn(Optional.empty());
        when(users.findByEmailIgnoreCase(anyString())).thenReturn(Optional.empty());
    }

    @Test
    void unknownAndWrongPasswordGetTheSameAnswer() {
        String unknown = messageOf(() -> auth.loginWithMfa(login("nobody", "whatever1"), "test"));
        String wrong = messageOf(() -> auth.loginWithMfa(login("alex", "wrong pass"), "test"));
        assertThat(unknown).isEqualTo(wrong).isEqualTo(AuthService.INVALID_LOGIN);
    }

    @Test
    void tenFailuresPauseTheAccountEvenWithTheRightPassword() {
        for (int i = 0; i < 10; i++) {
            assertThatThrownBy(() -> auth.loginWithMfa(login("alex", "wrong pass"), "test"))
                    .isExactlyInstanceOf(InvalidCredentialsException.class);
        }
        assertThatThrownBy(() -> auth.loginWithMfa(login("ALEX", "correct horse"), "test"))
                .isInstanceOf(TooManyAttemptsException.class);
    }

    @Test
    void passwordRules() {
        assertThatThrownBy(() -> PasswordRules.requireAcceptable("short")).isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> PasswordRules.requireAcceptable("x".repeat(73))).isInstanceOf(BadRequestException.class);
        PasswordRules.requireAcceptable("x".repeat(72));
        assertThat(PasswordRules.forCheck("y".repeat(90))).hasSize(72);
        // A multi-byte character is never split
        assertThat(PasswordRules.forCheck("é".repeat(40)).getBytes(java.nio.charset.StandardCharsets.UTF_8)).hasSize(72);
    }

    private static LoginRequest login(String id, String password) {
        LoginRequest r = new LoginRequest();
        r.setIdentifier(id);
        r.setPassword(password);
        return r;
    }

    private static String messageOf(Runnable r) {
        try {
            r.run();
            return null;
        } catch (RuntimeException e) {
            return e.getMessage();
        }
    }
}
