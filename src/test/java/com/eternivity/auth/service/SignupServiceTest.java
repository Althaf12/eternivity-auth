package com.eternivity.auth.service;

import com.eternivity.auth.dto.RegisterRequest;
import com.eternivity.auth.exception.SignupEndedException;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.time.Clock;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class SignupServiceTest {

    @Test
    void aCodeStopsWorkingAfterHalfAnHour() {
        AuthService auth = mock(AuthService.class);
        JavaMailSender mail = mock(JavaMailSender.class);
        Clock clock = mock(Clock.class);
        Instant start = Instant.parse("2026-12-26T00:00:00Z");
        when(clock.millis()).thenReturn(start.toEpochMilli());
        SignupService signups = new SignupService(auth, new BCryptPasswordEncoder(4), mail, clock);

        String token = signups.start(new RegisterRequest("asha", "asha@example.com", "correct horse", true));
        ArgumentCaptor<SimpleMailMessage> sent = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mail).send(sent.capture());
        String code = sent.getValue().getSubject().substring(0, 6);

        when(clock.millis()).thenReturn(start.toEpochMilli() + SignupService.VALID_MILLIS + 1);
        assertThatThrownBy(() -> signups.confirm(token, code, null)).isInstanceOf(SignupEndedException.class);
        verify(auth, never()).createAccount(any(), any(), any(), any());
    }
}
