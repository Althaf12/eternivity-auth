package com.eternivity.auth;

import ch.vorburger.mariadb4j.DB;
import ch.vorburger.mariadb4j.DBConfigurationBuilder;
import com.eternivity.auth.entity.User;
import com.eternivity.auth.repository.UserRepository;
import com.eternivity.auth.security.JwtTokenProvider;
import com.eternivity.auth.service.AccountDeletionService;
import com.eternivity.auth.service.GoogleOAuthService;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdToken;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdTokenVerifier;
import com.sun.net.httpserver.HttpServer;
import dev.samstevens.totp.code.DefaultCodeGenerator;
import io.jsonwebtoken.Claims;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.util.ReflectionTestUtils;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** The whole service on a throwaway MariaDB, with one small web server standing in for the four apps. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AccountDeletionTest {

    private static final String PASSWORD = "correct horse";
    private static final List<String> APPS = List.of("expense-tracker", "password-vault", "cricket-scorer", "task-reminder");

    /** What the apps were told, as "app action user". */
    private static final List<String> told = new CopyOnWriteArrayList<>();
    private static final Set<String> broken = ConcurrentHashMap.newKeySet();
    private static JwtTokenProvider tokensForApps;
    private static int nextAddress;

    private final HttpClient http = HttpClient.newHttpClient();
    private final String address = "10.0.0." + ++nextAddress;

    @Autowired
    JdbcTemplate jdbc;
    @Autowired
    UserRepository users;
    @Autowired
    JwtTokenProvider tokens;
    @Autowired
    AccountDeletionService deletions;
    @Autowired
    GoogleOAuthService google;
    @MockitoBean
    JavaMailSender mail;
    @LocalServerPort
    int port;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) throws Exception {
        DB db = DB.newEmbeddedDB(DBConfigurationBuilder.newBuilder().setPort(0).build());
        db.start();
        db.createDB("auth_test");
        String url = "jdbc:mysql://localhost:" + db.getConfiguration().getPort() + "/auth_test?useSSL=false&allowPublicKeyRetrieval=true";
        registry.add("spring.datasource.url", () -> url);
        registry.add("spring.datasource.username", () -> "root");
        registry.add("spring.datasource.password", () -> "");
        registry.add("spring.jpa.hibernate.ddl-auto", () -> "create");
        registry.add("spring.cloud.vault.enabled", () -> false);
        registry.add("jwt.secret", () -> "test-only-secret-that-is-long-enough-for-hmac-signing!!");
        registry.add("jwt.access-token.expiration", () -> 900_000);
        registry.add("jwt.refresh-token.expiration", () -> 604_800_000);
        registry.add("app.cookie.domain", () -> "localhost");
        registry.add("app.cookie.secure", () -> false);
        registry.add("mfa.encryption-key", () -> "test-only-mfa-key");
        registry.add("app.password-reset.token-expiry-minutes", () -> 30);
        registry.add("app.password-reset.frontend-url", () -> "http://portal.test/reset-password");

        HttpServer apps = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        apps.createContext("/", exchange -> {
            String[] path = exchange.getRequestURI().getPath().split("/"); // /app/api/internal/account/action
            Claims claims = tokensForApps.getAllClaimsFromToken(exchange.getRequestHeaders().getFirst("Authorization").substring(7));
            boolean ok = "account_service".equals(claims.get("type")) && path[5].equals(claims.get("action"));
            told.add(path[1] + " " + path[5] + " " + claims.getSubject());
            exchange.sendResponseHeaders(!ok ? 401 : broken.contains(path[1]) ? 500 : 204, -1);
            exchange.close();
        });
        apps.start();
        for (String app : APPS) {
            registry.add("app.deletion.apps." + app, () -> "http://127.0.0.1:" + apps.getAddress().getPort() + "/" + app);
        }
    }

    @BeforeEach
    void setUp() {
        tokensForApps = tokens;
        broken.clear();
        told.clear();
    }

    @Test
    void closesAtOnceAndErasesEverythingAfterTheWait() throws Exception {
        register("stays");
        Map<String, Long> before = rows();
        Session leaving = register("leaves");
        UUID id = idOf("leaves");
        jdbc.update("INSERT INTO oauth_accounts (user_id, provider, provider_user_id) VALUES (?, 'google', 'g-leaves')", id.toString());
        jdbc.update("INSERT INTO password_reset_tokens (user_id, token_hash, expires_at, created_at) VALUES (?, 'h', NOW(), NOW())", id.toString());

        Answer asked = post("/deletion", "{\"password\":\"" + PASSWORD + "\"}", leaving);
        assertThat(asked.status()).as(asked.body()).isEqualTo(200);
        assertThat(asked.body()).contains(LocalDate.now().plusDays(14).toString());
        assertThat(told).containsExactlyInAnyOrderElementsOf(toldAll("pause", id));
        verify(mail, timeout(5000)).send(argThat((SimpleMailMessage m) -> m != null && m.getTo()[0].equals("leaves@example.com")
                && m.getSubject().contains("will be deleted")));

        Map<String, Long> filled = rows();
        for (String table : before.keySet()) {
            assertThat(filled.get(table)).as(table + " is part of this test").isGreaterThan(before.get(table));
        }

        // Old sessions are over, in the browser that asked and everywhere else
        assertThat(get("/me", leaving).status()).isEqualTo(401);
        assertThat(post("/refresh", "", leaving).status()).isEqualTo(401);

        // Not a day early
        jdbc.update("UPDATE account_deletions SET erase_after = NOW() + INTERVAL 1 HOUR");
        run();
        assertThat(rows()).isEqualTo(filled);

        told.clear();
        jdbc.update("UPDATE account_deletions SET erase_after = NOW() - INTERVAL 1 MINUTE");
        run();
        assertThat(told).containsExactlyInAnyOrderElementsOf(toldAll("erase", id));
        assertThat(rows()).isEqualTo(before);
        verify(mail, timeout(5000)).send(argThat((SimpleMailMessage m) -> m != null && m.getSubject().contains("has been deleted")));
        assertThat(login("stays").status()).isEqualTo(200);
        assertThat(login("leaves").status()).isEqualTo(401);
    }

    @Test
    void anAppThatFailsKeepsTheAccountInTheQueueUntilItConfirms() throws Exception {
        Session s = register("retry");
        UUID id = idOf("retry");
        broken.add("cricket-scorer");
        assertThat(post("/deletion", "{\"password\":\"" + PASSWORD + "\"}", s).status()).isEqualTo(200);

        told.clear();
        broken.clear();
        run();
        assertThat(told).as("the pause is sent again").containsExactlyInAnyOrderElementsOf(toldAll("pause", id));
        told.clear();
        run();
        assertThat(told).as("and not again once confirmed").isEmpty();

        String closingToken = closingToken(login("retry"));
        broken.add("password-vault");
        jdbc.update("UPDATE account_deletions SET erase_after = NOW() - INTERVAL 1 MINUTE");
        run();
        assertThat(users.findById(id)).isPresent();
        assertThat(jdbc.queryForObject("SELECT last_error FROM account_deletions", String.class)).isEqualTo("Password Vault answered 500");
        verify(mail, timeout(5000)).send(argThat((SimpleMailMessage m) -> m != null && m.getTo()[0].equals("privacy@eternivity.com")));

        // Some apps have erased by now, so it can no longer be kept
        assertThat(post("/deletion/cancel", "{\"closingToken\":\"" + closingToken + "\"}", null).status()).isEqualTo(409);
        Answer tooLate = login("retry");
        assertThat(tooLate.status()).isEqualTo(403);
        assertThat(tooLate.body()).contains("ACCOUNT_CLOSING").doesNotContain("closingToken");

        broken.clear();
        run();
        assertThat(users.findById(id)).isEmpty();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM account_deletions", Long.class)).isZero();
    }

    @Test
    void signingInOffersToKeepTheAccount() throws Exception {
        Session s = register("keeps");
        UUID id = idOf("keeps");
        post("/deletion", "{\"password\":\"" + PASSWORD + "\"}", s);

        Answer signIn = login("keeps");
        assertThat(signIn.status()).isEqualTo(403);
        assertThat(signIn.session().cookies()).isEmpty();
        assertThat(signIn.body()).contains("ACCOUNT_CLOSING", LocalDate.now().plusDays(14).toString(), "To keep it, sign in at eternivity.com");
        String token = closingToken(signIn);
        assertThat(get("/me", new Session("access_token=" + token)).status()).as("the token is not a session").isEqualTo(401);

        told.clear();
        broken.add("task-reminder");
        Answer kept = post("/deletion/cancel", "{\"closingToken\":\"" + token + "\"}", null);
        assertThat(kept.status()).isEqualTo(200);
        assertThat(get("/me", kept.session()).status()).isEqualTo(200);
        assertThat(login("keeps").status()).isEqualTo(200);
        assertThat(told).containsExactlyInAnyOrderElementsOf(toldAll("resume", id));

        broken.clear();
        run();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM account_deletions", Long.class)).isZero();
        assertThat(users.findById(id)).isPresent();
        assertThat(post("/deletion/cancel", "{\"closingToken\":\"" + token + "\"}", null).status()).isEqualTo(409);

        // Asking again later works
        assertThat(post("/deletion", "{\"password\":\"" + PASSWORD + "\"}", kept.session()).status()).isEqualTo(200);
        assertThat(login("keeps").status()).isEqualTo(403);
        jdbc.update("DELETE FROM account_deletions");
    }

    @Test
    void onlyTheOwnerCanAsk() throws Exception {
        Session s = register("owner");
        assertThat(post("/deletion", "{\"password\":\"" + PASSWORD + "\"}", null).status()).isEqualTo(401);
        assertThat(post("/deletion", "{}", s).status()).isEqualTo(400);
        assertThat(post("/deletion", "{\"password\":\"wrong pass\"}", s).status()).isEqualTo(400);
        assertThat(post("/deletion/cancel", "{}", null).status()).isEqualTo(409);
        // A sign-in token is not a closing token
        String access = s.cookies().replaceAll(".*access_token=([^;]+).*", "$1");
        assertThat(post("/deletion/cancel", "{\"closingToken\":\"" + access + "\"}", null).status()).isEqualTo(409);
        assertThat(get("/me", s).status()).isEqualTo(200);
        assertThat(told).isEmpty();
        verify(mail, never()).send(argThat((SimpleMailMessage m) -> m != null && !m.getSubject().contains("Eternivity code")));
    }

    @Test
    void twoStepSignInNeedsTheCodeToAskAndToKeep() throws Exception {
        Session s = register("mfa");
        String secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
        assertThat(post("/mfa/enable", "{\"secret\":\"" + secret + "\",\"code\":\"" + code(secret) + "\"}", s).status()).isEqualTo(200);

        assertThat(post("/deletion", "{\"password\":\"" + PASSWORD + "\"}", s).status()).isEqualTo(400);
        assertThat(post("/deletion", "{\"password\":\"" + PASSWORD + "\",\"code\":\"000000\"}", s).status()).isEqualTo(400);
        assertThat(post("/deletion", "{\"password\":\"" + PASSWORD + "\",\"code\":\"" + code(secret) + "\"}", s).status()).isEqualTo(200);

        Answer first = login("mfa");
        assertThat(first.status()).as("the password alone does not reveal it").isEqualTo(200);
        assertThat(first.body()).contains("MFA_REQUIRED").doesNotContain("closingToken");
        Answer second = post("/mfa/verify", "{\"tempToken\":\"" + field(first, "tempToken") + "\",\"code\":\"" + code(secret) + "\"}", null);
        assertThat(second.status()).isEqualTo(403);
        Answer kept = post("/deletion/cancel", "{\"closingToken\":\"" + closingToken(second) + "\"}", null);
        assertThat(kept.status()).isEqualTo(200);
        assertThat(get("/me", kept.session()).body()).contains("\"mfaEnabled\":true");
    }

    @Test
    void googleAccountsConfirmWithGoogle() throws Exception {
        long now = System.currentTimeMillis() / 1000;
        GoogleIdTokenVerifier verifier = mock(GoogleIdTokenVerifier.class);
        GoogleIdToken fresh = googleToken("g-1", now);
        GoogleIdToken old = googleToken("g-1", now - 3600);
        GoogleIdToken other = googleToken("g-2", now);
        when(verifier.verify("fresh")).thenReturn(fresh);
        when(verifier.verify("old")).thenReturn(old);
        when(verifier.verify("other")).thenReturn(other);
        ReflectionTestUtils.setField(google, "verifier", verifier);

        Answer in = post("/google", "{\"credential\":\"fresh\"}", null);
        assertThat(in.status()).as(in.body()).isEqualTo(200);
        assertThat(post("/deletion", "{\"password\":\"anything\"}", in.session()).status()).isEqualTo(400);
        assertThat(post("/deletion", "{\"googleCredential\":\"old\"}", in.session()).status()).isEqualTo(400);
        assertThat(post("/deletion", "{\"googleCredential\":\"other\"}", in.session()).status()).isEqualTo(400);
        assertThat(post("/deletion", "{\"googleCredential\":\"fresh\"}", in.session()).status()).isEqualTo(200);

        Answer again = post("/google", "{\"credential\":\"fresh\"}", null);
        assertThat(again.status()).isEqualTo(403);
        assertThat(post("/deletion/cancel", "{\"closingToken\":\"" + closingToken(again) + "\"}", null).status()).isEqualTo(200);
    }

    @Test
    void theHourlyJobIsOffUnlessSwitchedOn() throws Exception {
        Session s = register("local");
        post("/deletion", "{\"password\":\"" + PASSWORD + "\"}", s);
        jdbc.update("UPDATE account_deletions SET erase_after = NOW() - INTERVAL 1 MINUTE");
        ReflectionTestUtils.invokeMethod(deletions, "scheduled");
        assertThat(users.findByUsername("local")).isPresent();
        jdbc.update("DELETE FROM account_deletions");
    }

    // ---- helpers ----

    record Session(String cookies) {
    }

    record Answer(int status, String body, Session session) {
    }

    private void run() {
        ReflectionTestUtils.invokeMethod(deletions, "runDue");
    }

    private Session register(String name) throws Exception {
        String email = name + "@example.com";
        Answer asked = post("/register", "{\"username\":\"" + name + "\",\"email\":\"" + email + "\",\"password\":\"" + PASSWORD + "\",\"emailCode\":true}", null);
        assertThat(asked.status()).as(asked.body()).isEqualTo(202);
        Answer made = post("/register/verify", "{\"signupToken\":\"" + field(asked, "signupToken") + "\",\"code\":\"" + SignupTest.newestCode(mail, email) + "\"}", null);
        assertThat(made.status()).as(made.body()).isEqualTo(201);
        return made.session();
    }

    private Answer login(String name) throws Exception {
        return post("/login", "{\"identifier\":\"" + name + "\",\"password\":\"" + PASSWORD + "\"}", null);
    }

    private UUID idOf(String name) {
        return users.findByUsername(name).map(User::getUserId).orElseThrow();
    }

    private static List<String> toldAll(String action, UUID id) {
        return APPS.stream().map(app -> app + " " + action + " " + id).toList();
    }

    private static String code(String secret) throws Exception {
        return new DefaultCodeGenerator().generate(secret, System.currentTimeMillis() / 1000 / 30);
    }

    private static GoogleIdToken googleToken(String subject, long issuedAt) {
        GoogleIdToken.Payload payload = new GoogleIdToken.Payload();
        payload.setSubject(subject);
        payload.setEmail(subject + "@gmail.test");
        payload.setEmailVerified(true);
        payload.setIssuedAtTimeSeconds(issuedAt);
        GoogleIdToken token = mock(GoogleIdToken.class);
        when(token.getPayload()).thenReturn(payload);
        return token;
    }

    private static String closingToken(Answer a) {
        return field(a, "closingToken");
    }

    private static String field(Answer a, String name) {
        Matcher m = Pattern.compile("\"" + name + "\":\"([^\"]+)\"").matcher(a.body());
        assertThat(m.find()).as(name + " in " + a.body()).isTrue();
        return m.group(1);
    }

    /** How many rows each table has, so a leftover anywhere shows, also in tables added later. */
    private Map<String, Long> rows() {
        Map<String, Long> out = new TreeMap<>();
        for (String t : jdbc.queryForList("SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE()"
                + " AND table_type = 'BASE TABLE'", String.class)) {
            out.put(t, jdbc.queryForObject("SELECT COUNT(*) FROM `" + t + "`", Long.class));
        }
        return out;
    }

    private Answer get(String path, Session session) throws Exception {
        return send(request(path, session).GET());
    }

    private Answer post(String path, String json, Session session) throws Exception {
        return send(request(path, session).header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(json)));
    }

    private HttpRequest.Builder request(String path, Session session) {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/auth" + path))
                .header("X-Forwarded-For", address).header("CF-Connecting-IP", address);
        if (session != null) {
            b.header("Cookie", session.cookies());
        }
        return b;
    }

    private Answer send(HttpRequest.Builder b) throws Exception {
        HttpResponse<String> r = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
        String cookies = r.headers().allValues("Set-Cookie").stream().map(c -> c.split(";", 2)[0])
                .filter(c -> !c.endsWith("=")).collect(Collectors.joining("; "));
        return new Answer(r.statusCode(), r.body(), new Session(cookies));
    }
}
