package com.eternivity.auth.service;

import com.eternivity.auth.entity.PasswordResetToken;
import com.eternivity.auth.entity.User;
import com.eternivity.auth.repository.PasswordResetTokenRepository;
import com.eternivity.auth.repository.RefreshTokenRepository;
import com.eternivity.auth.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.time.LocalDateTime;
import java.util.Optional;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Audit H8: a password reset must sign out every existing session.
 */
class PasswordResetServiceTest {

    @Test
    void resetEndsAllSessionsAndOtherResetLinks() {
        UserRepository users = mock(UserRepository.class);
        PasswordResetTokenRepository resetTokens = mock(PasswordResetTokenRepository.class);
        RefreshTokenRepository refreshTokens = mock(RefreshTokenRepository.class);
        PasswordResetService service = new PasswordResetService(users, resetTokens, mock(JavaMailSender.class),
                new BCryptPasswordEncoder(4), refreshTokens);

        UUID userId = UUID.randomUUID();
        User user = new User();
        user.setUserId(userId);
        PasswordResetToken token = new PasswordResetToken();
        token.setUserId(userId.toString());
        when(resetTokens.findValidTokenByHash(anyString(), any())).thenReturn(Optional.of(token));
        when(users.findById(userId)).thenReturn(Optional.of(user));

        service.resetPassword("raw-token", "a-brand-new-password");

        verify(refreshTokens).revokeAllByUserId(eq(userId.toString()), any(LocalDateTime.class));
        verify(resetTokens).invalidateAllTokensForUser(eq(userId.toString()), any(LocalDateTime.class));
    }
}
