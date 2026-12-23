package com.eternivity.auth.service;

import com.eternivity.auth.dto.AccountDeletionRequest;
import com.eternivity.auth.entity.User;
import com.eternivity.auth.exception.BadRequestException;
import com.eternivity.auth.exception.TooManyAttemptsException;
import com.eternivity.auth.exception.UserNotFoundException;
import com.eternivity.auth.ratelimit.RateLimiter;
import com.eternivity.auth.repository.UserRepository;
import com.eternivity.auth.security.JwtTokenProvider;
import com.eternivity.auth.security.PasswordRules;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

/**
 * Deletes a person's account in every app. Asking closes the account at once; after the waiting time each
 * app erases its data, and this service's own record goes last, so a failed app is simply asked again.
 */
@Service
public class AccountDeletionService {

    private static final Logger log = LoggerFactory.getLogger(AccountDeletionService.class);

    private final AccountDeletionStore store;
    private final AppAccounts apps;
    private final AuthService authService;
    private final MfaService mfaService;
    private final GoogleOAuthService googleOAuthService;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtTokenProvider tokenProvider;
    private final JavaMailSender mailSender;
    private final JdbcTemplate jdbc;
    private final TransactionTemplate transaction;

    private final RateLimiter failedPasswords = new RateLimiter(10, 15 * 60_000L);
    private final RateLimiter alerts = new RateLimiter(1, 24 * 60 * 60_000L);

    /** One step at a time per account, so the apps never hear "pause" and "resume" in the wrong order. */
    private final Object[] locks = new Object[64];

    @Value("${app.deletion.grace-days}")
    private int graceDays;

    @Value("${app.deletion.job-enabled}")
    private boolean jobEnabled;

    @Value("${app.deletion.alert-email}")
    private String alertEmail;

    @Value("${spring.mail.username:no-reply@eternivity.com}")
    private String fromEmail;

    public AccountDeletionService(AccountDeletionStore store, AppAccounts apps, AuthService authService,
                                  MfaService mfaService, GoogleOAuthService googleOAuthService,
                                  UserRepository userRepository, PasswordEncoder passwordEncoder,
                                  JwtTokenProvider tokenProvider, JavaMailSender mailSender, JdbcTemplate jdbc,
                                  TransactionTemplate transaction) {
        this.store = store;
        this.apps = apps;
        this.authService = authService;
        this.mfaService = mfaService;
        this.googleOAuthService = googleOAuthService;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.tokenProvider = tokenProvider;
        this.mailSender = mailSender;
        this.jdbc = jdbc;
        this.transaction = transaction;
        for (int i = 0; i < locks.length; i++) {
            locks[i] = new Object();
        }
    }

    public boolean isAvailable() {
        return store.isReady();
    }

    /** Closes the account and starts the wait. Returns the day it will be erased. */
    public LocalDate request(UUID userId, AccountDeletionRequest proof) {
        User user = userRepository.findById(userId).orElseThrow(() -> new UserNotFoundException("User not found"));
        requireOwner(user, proof);

        LocalDate eraseOn;
        synchronized (lock(userId)) {
            LocalDateTime now = LocalDateTime.now();
            transaction.executeWithoutResult(t -> {
                store.request(userId, now, now.plusDays(graceDays));
                authService.logoutAll(userId);
            });
            eraseOn = store.find(userId).orElseThrow().eraseAfter().toLocalDate();
            pause(userId);
        }
        log.info("Account {} closed; to be erased on {}", userId, eraseOn);
        mail(user.getEmail(), "Your Eternivity account will be deleted", """
                Hello %s,

                You asked us to delete your Eternivity account. It is now closed, and on %s it will be
                deleted for good, with everything saved in Expense Tracker, Password Vault, Cricket Scorer
                and Task Reminder.

                Changed your mind? Sign in at https://eternivity.com/login before that day and choose to
                keep your account.

                If this was not you, do the same now, then change your password.

                Eternivity
                """.formatted(user.getUsername(), text(eraseOn)));
        return eraseOn;
    }

    /** Keeps the account and signs the person in. Empty when the token is bad or it is too late. */
    public Optional<AuthService.TokenPair> cancel(String closingToken, String deviceInfo) {
        UUID userId = tokenProvider.validateClosingToken(closingToken);
        if (userId == null) {
            return Optional.empty();
        }
        synchronized (lock(userId)) {
            if (!store.cancel(userId)) {
                return Optional.empty();
            }
            resume(userId);
        }
        log.info("Account {} kept; deletion cancelled", userId);
        // The token was only given out after the password or Google, and the code if there is one
        return userRepository.findById(userId).map(user -> authService.completeMfaLogin(user, deviceInfo));
    }

    /** Off unless switched on, so a developer's machine never erases anyone. */
    @Scheduled(cron = "${app.deletion.cron}")
    void scheduled() {
        if (jobEnabled) {
            runDue();
        }
    }

    void runDue() {
        for (AccountDeletionStore.Deletion seen : store.all()) {
            UUID userId = seen.userId();
            try {
                synchronized (lock(userId)) {
                    // Read again: the person may have kept the account since the list was made
                    AccountDeletionStore.Deletion d = store.find(userId).orElse(null);
                    if (d == null) {
                        continue;
                    }
                    if (d.state() == AccountDeletionStore.State.CANCELLED) {
                        resume(userId);
                    } else if (store.startErasing(userId, LocalDateTime.now())) {
                        erase(userId);
                    } else if (!d.appsTold()) {
                        pause(userId);
                    }
                }
            } catch (RuntimeException e) {
                log.error("Deleting account {} failed; it will be tried again", userId, e);
                alert(userId, e.getClass().getSimpleName());
            }
        }
    }

    private void pause(UUID userId) {
        List<String> problems = apps.tell(AppAccounts.Action.PAUSE, userId);
        if (problems.isEmpty()) {
            store.appsTold(userId);
        } else {
            log.warn("Closing account {}: {}; will ask again", userId, problems);
            store.failed(userId, String.join("; ", problems));
        }
    }

    private void resume(UUID userId) {
        List<String> problems = apps.tell(AppAccounts.Action.RESUME, userId);
        if (problems.isEmpty()) {
            store.remove(userId);
        } else {
            log.warn("Reopening account {}: {}; will ask again", userId, problems);
            store.failed(userId, String.join("; ", problems));
        }
    }

    private void erase(UUID userId) {
        List<String> problems = apps.tell(AppAccounts.Action.ERASE, userId);
        if (!problems.isEmpty()) {
            log.error("Erasing account {}: {}; will ask again", userId, problems);
            store.failed(userId, String.join("; ", problems));
            alert(userId, String.join("; ", problems));
            return;
        }
        User user = userRepository.findById(userId).orElse(null);
        String id = userId.toString();
        transaction.executeWithoutResult(t -> {
            for (String table : List.of("refresh_tokens", "password_reset_tokens", "oauth_accounts", "user_subscriptions", "users")) {
                jdbc.update("DELETE FROM " + table + " WHERE user_id = ?", id);
            }
            store.remove(userId);
        });
        log.info("Account {} erased everywhere", userId);
        if (user != null) {
            mail(user.getEmail(), "Your Eternivity account has been deleted", """
                    Hello %s,

                    Your Eternivity account and everything saved in its apps have been deleted. This is the
                    last email you will get from us about it.

                    Eternivity
                    """.formatted(user.getUsername()));
        }
    }

    private void requireOwner(User user, AccountDeletionRequest proof) {
        String key = user.getUserId().toString();
        if (failedPasswords.isBlocked(key)) {
            throw new TooManyAttemptsException("Too many wrong passwords. Try again in 15 minutes.");
        }
        if (hasText(proof.googleCredential())) {
            googleOAuthService.requireRecentSignIn(user, proof.googleCredential());
        } else if (!hasText(user.getPasswordHash())) {
            throw new BadRequestException("Confirm with Google to delete this account");
        } else if (!passwordEncoder.matches(PasswordRules.forCheck(proof.password()), user.getPasswordHash())) {
            failedPasswords.tryAcquire(key);
            throw new BadRequestException("That password is not right");
        }
        if (Boolean.TRUE.equals(user.getMfaEnabled())) {
            if (!hasText(proof.code())) {
                throw new BadRequestException("Enter the 6-digit code from your authenticator app");
            }
            if (!mfaService.verifyOtp(user.getUserId(), proof.code().trim())) {
                throw new BadRequestException("That code is not right. Try the newest one.");
            }
        }
        failedPasswords.reset(key);
    }

    /** Someone has to look when an account cannot be erased: people were promised a date. */
    private void alert(UUID userId, String problem) {
        if (hasText(alertEmail) && alerts.tryAcquire(userId.toString())) {
            mail(alertEmail, "Eternivity: an account could not be deleted", """
                    Account %s is due to be deleted, but this went wrong: %s

                    It is tried again every hour. This email repeats at most once a day per account.
                    """.formatted(userId, problem));
        }
    }

    /** In the background and never fatal: a mail problem must not stop someone leaving. */
    private void mail(String to, String subject, String body) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(fromEmail);
        message.setTo(to);
        message.setSubject(subject);
        message.setText(body);
        CompletableFuture.runAsync(() -> {
            try {
                mailSender.send(message);
            } catch (RuntimeException e) {
                log.error("Could not send the mail '{}'", subject, e);
            }
        });
    }

    private Object lock(UUID userId) {
        return locks[Math.floorMod(userId.hashCode(), locks.length)];
    }

    private static String text(LocalDate day) {
        return day.format(DateTimeFormatter.ofPattern("d MMMM yyyy", Locale.ENGLISH));
    }

    private static boolean hasText(String s) {
        return s != null && !s.isBlank();
    }
}
