package com.eternivity.auth.service;

import com.eternivity.auth.dto.RegisterRequest;
import com.eternivity.auth.exception.BadRequestException;
import com.eternivity.auth.exception.MailSendingException;
import com.eternivity.auth.exception.SignupEndedException;
import com.eternivity.auth.exception.TooManyAttemptsException;
import com.eternivity.auth.ratelimit.RateLimiter;
import com.eternivity.auth.security.PasswordRules;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.time.Clock;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Creating an account with a password: the account is made only once the person has typed the code we emailed,
 * so every new account has an address its owner can read.
 *
 * <p>Unfinished sign-ups live in memory, never in the database. Auth runs as one instance, and a restart only
 * means filling in the form again. A code works only with the token given to the browser that asked for it, so
 * nobody can be talked into confirming an account that somebody else started with their address.
 */
@Service
public class SignupService {

    private static final Logger log = LoggerFactory.getLogger(SignupService.class);

    static final long VALID_MILLIS = 30 * 60_000L;
    static final int MAX_WRONG_CODES = 10;
    private static final int MAX_WAITING = 10_000;
    private static final String ENDED = "This sign-up has expired. Create your account again.";

    private static final class Waiting {
        private final String username;
        private final String email;
        private final String passwordHash;
        private String code;
        private long validUntil;
        private int wrongCodes;

        private Waiting(String username, String email, String passwordHash) {
            this.username = username;
            this.email = email;
            this.passwordHash = passwordHash;
        }
    }

    private final AuthService authService;
    private final PasswordEncoder passwordEncoder;
    private final JavaMailSender mailSender;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();
    private final Map<String, Waiting> waiting = new ConcurrentHashMap<>();
    /** So nobody's inbox can be flooded with codes they did not ask for. */
    private final RateLimiter mailsPerAddress;

    @Value("${spring.mail.username:no-reply@eternivity.com}")
    private String fromEmail;

    @org.springframework.beans.factory.annotation.Autowired
    public SignupService(AuthService authService, PasswordEncoder passwordEncoder, JavaMailSender mailSender) {
        this(authService, passwordEncoder, mailSender, Clock.systemUTC());
    }

    SignupService(AuthService authService, PasswordEncoder passwordEncoder, JavaMailSender mailSender, Clock clock) {
        this.authService = authService;
        this.passwordEncoder = passwordEncoder;
        this.mailSender = mailSender;
        this.clock = clock;
        this.mailsPerAddress = new RateLimiter(5, 60 * 60_000L, clock);
    }

    /** Emails a code and returns the token that goes with it. Nothing is saved yet. */
    public String start(RegisterRequest request) {
        authService.requireAvailable(request.getUsername(), request.getEmail());
        PasswordRules.requireAcceptable(request.getPassword());
        waiting.values().removeIf(w -> w.validUntil < clock.millis());
        if (waiting.size() >= MAX_WAITING) {
            throw new TooManyAttemptsException("Too many people are signing up right now. Try again in a few minutes.");
        }

        Waiting signup = new Waiting(request.getUsername(), request.getEmail(), passwordEncoder.encode(request.getPassword()));
        sendCode(signup);
        String token = newToken();
        waiting.put(token, signup);
        return token;
    }

    /** Emails a new code. The one before it stops working. */
    public void resend(String token) {
        Waiting signup = find(token);
        synchronized (signup) {
            sendCode(signup);
        }
    }

    /** Creates the account and signs in, if this is the code we emailed. */
    public AuthService.TokenPair confirm(String token, String code, String deviceInfo) {
        Waiting signup = find(token);
        synchronized (signup) {
            if (waiting.get(token) != signup) {
                throw new SignupEndedException(ENDED); // finished or used up while this request waited
            }
            if (code == null || !signup.code.equals(code.trim())) {
                if (++signup.wrongCodes >= MAX_WRONG_CODES) {
                    waiting.remove(token);
                    throw new SignupEndedException("Too many wrong codes. Create your account again.");
                }
                throw new BadRequestException("That code is not right. Use the code from the newest email.");
            }
            AuthService.TokenPair session = authService.createAccount(
                    signup.username, signup.email, signup.passwordHash, deviceInfo);
            waiting.remove(token);
            return session;
        }
    }

    private Waiting find(String token) {
        Waiting signup = token == null ? null : waiting.get(token);
        if (signup == null) {
            throw new SignupEndedException(ENDED);
        }
        synchronized (signup) {
            if (signup.validUntil < clock.millis()) {
                waiting.remove(token);
                throw new SignupEndedException(ENDED);
            }
        }
        return signup;
    }

    private void sendCode(Waiting signup) {
        if (!mailsPerAddress.tryAcquire(signup.email.toLowerCase(Locale.ROOT))) {
            throw new TooManyAttemptsException(
                    "We have already sent several codes to this address. Check your spam folder, or try again in an hour.");
        }
        String code = String.format(Locale.ROOT, "%06d", random.nextInt(1_000_000));

        // No username here: whoever typed this address chose it, and the reader may be a stranger to them
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(fromEmail);
        message.setTo(signup.email);
        message.setSubject(code + " is your Eternivity code");
        message.setText("""
                Hello,

                Your code to create an Eternivity account is:

                %s

                Type it on the page where you signed up. It works for %d minutes.
                Never give this code to anyone. We will not ask you for it.

                If you did not try to create an account, ignore this email. No account is made without the code.

                The Eternivity Team
                """.formatted(code, VALID_MILLIS / 60_000));
        try {
            mailSender.send(message);
        } catch (MailException e) {
            log.error("Could not send a sign-up code", e);
            throw new MailSendingException("We could not send the email. Check the address, or try again in a few minutes.", e);
        }
        signup.code = code;
        signup.validUntil = clock.millis() + VALID_MILLIS;
    }

    private String newToken() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
