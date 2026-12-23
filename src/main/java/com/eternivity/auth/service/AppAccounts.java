package com.eternivity.auth.service;

import com.eternivity.auth.security.JwtTokenProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Tells every app to pause, resume or erase one person's account. Each app answers 204 when it is done and
 * may be told the same thing twice. A new app that keeps data about people must be added here.
 */
@Component
public class AppAccounts {

    public enum Action { PAUSE, RESUME, ERASE }

    private final JwtTokenProvider tokenProvider;
    private final Map<String, String> apps = new LinkedHashMap<>();
    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(2)).build();

    public AppAccounts(JwtTokenProvider tokenProvider,
                       @Value("${app.deletion.apps.expense-tracker}") String expenseTracker,
                       @Value("${app.deletion.apps.password-vault}") String passwordVault,
                       @Value("${app.deletion.apps.cricket-scorer}") String cricketScorer,
                       @Value("${app.deletion.apps.task-reminder}") String taskReminder) {
        this.tokenProvider = tokenProvider;
        apps.put("Expense Tracker", expenseTracker);
        apps.put("Password Vault", passwordVault);
        apps.put("Cricket Scorer", cricketScorer);
        apps.put("Task Reminder", taskReminder);
    }

    /** Asks all apps, even after one fails. Returns what went wrong per app; empty when all confirmed. */
    public List<String> tell(Action action, UUID userId) {
        String name = action.name().toLowerCase(java.util.Locale.ROOT);
        String token = tokenProvider.generateAccountServiceToken(userId, name);
        List<String> problems = new ArrayList<>();
        apps.forEach((app, url) -> {
            HttpRequest request = HttpRequest.newBuilder(URI.create(url + "/api/internal/account/" + name))
                    .timeout(Duration.ofSeconds(action == Action.ERASE ? 60 : 5))
                    .header("Authorization", "Bearer " + token)
                    .POST(HttpRequest.BodyPublishers.noBody()).build();
            try {
                int status = http.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
                if (status != 204) {
                    problems.add(app + " answered " + status);
                }
            } catch (IOException e) {
                problems.add(app + " could not be reached (" + e.getClass().getSimpleName() + ")");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                problems.add(app + " was not asked: shutting down");
            }
        });
        return problems;
    }
}
