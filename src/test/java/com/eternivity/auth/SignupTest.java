package com.eternivity.auth;

import ch.vorburger.mariadb4j.DB;
import ch.vorburger.mariadb4j.DBConfigurationBuilder;
import com.eternivity.auth.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.mail.MailSendException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/** Creating an account with a password: no account until the emailed code is typed. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class SignupTest {

    private static int nextAddress;

    private final HttpClient http = HttpClient.newHttpClient();
    private final String address = "10.1.0." + ++nextAddress;

    @Autowired
    UserRepository users;
    @MockitoBean
    JavaMailSender mail;
    @LocalServerPort
    int port;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) throws Exception {
        DB db = DB.newEmbeddedDB(DBConfigurationBuilder.newBuilder().setPort(0).build());
        db.start();
        db.createDB("signup_test");
        String url = "jdbc:mysql://localhost:" + db.getConfiguration().getPort() + "/signup_test?useSSL=false&allowPublicKeyRetrieval=true";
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
    }

    @Test
    void theAccountIsMadeOnlyWithTheEmailedCode() throws Exception {
        HttpResponse<String> asked = register("asha", "asha@example.com");
        assertThat(asked.statusCode()).as(asked.body()).isEqualTo(202);
        assertThat(asked.headers().allValues("Set-Cookie")).isEmpty();
        assertThat(users.existsByUsername("asha")).isFalse();
        assertThat(login("asha").statusCode()).isEqualTo(401);
        String code = newestCode(mail, "asha@example.com");
        assertThat(asked.body()).as("the answer must not give the code away").doesNotContain(code);

        String token = token(asked);
        HttpResponse<String> wrong = confirm(token, otherThan(code));
        assertThat(wrong.statusCode()).isEqualTo(400);
        assertThat(wrong.body()).contains("That code is not right");
        assertThat(users.existsByUsername("asha")).isFalse();

        HttpResponse<String> made = confirm(token, code);
        assertThat(made.statusCode()).as(made.body()).isEqualTo(201);
        String cookies = made.headers().allValues("Set-Cookie").stream().map(c -> c.split(";")[0]).collect(Collectors.joining("; "));
        HttpResponse<String> me = http.send(request("/me").header("Cookie", cookies).GET().build(), HttpResponse.BodyHandlers.ofString());
        assertThat(me.statusCode()).isEqualTo(200);
        assertThat(me.body()).contains("asha@example.com", "\"hasPassword\":true", "ExpenseTracker");
        assertThat(login("asha").statusCode()).isEqualTo(200);

        assertThat(confirm(token, code).statusCode()).as("a code works once").isEqualTo(410);
    }

    @Test
    void aCodeWorksOnlyForTheSignUpItWasSentFor() throws Exception {
        String attacker = token(register("mallory", "victim@example.com"));
        String attackersCode = newestCode(mail, "victim@example.com");
        String victim = token(register("victim", "victim@example.com"));
        String victimsCode = newestCode(mail, "victim@example.com");
        if (!attackersCode.equals(victimsCode)) {
            assertThat(confirm(victim, attackersCode).statusCode()).isEqualTo(400);
        }
        assertThat(confirm(victim, victimsCode).statusCode()).isEqualTo(201);

        HttpResponse<String> late = confirm(attacker, attackersCode);
        assertThat(late.statusCode()).isEqualTo(400);
        assertThat(late.body()).contains("ALREADY_EXISTS");
        assertThat(users.existsByUsername("mallory")).isFalse();
    }

    @Test
    void aNewCodeReplacesTheOldOneAndMailsAreLimited() throws Exception {
        String token = token(register("ravi", "ravi@example.com"));
        String first = newestCode(mail, "ravi@example.com");
        assertThat(post("/register/resend", "{\"signupToken\":\"" + token + "\"}").statusCode()).isEqualTo(200);
        String second = newestCode(mail, "ravi@example.com");
        if (!first.equals(second)) {
            assertThat(confirm(token, first).statusCode()).isEqualTo(400);
        }
        for (int i = 0; i < 3; i++) {
            assertThat(post("/register/resend", "{\"signupToken\":\"" + token + "\"}").statusCode()).isEqualTo(200);
        }
        assertThat(post("/register/resend", "{\"signupToken\":\"" + token + "\"}").statusCode()).isEqualTo(429);
        assertThat(register("ravi2", "Ravi@example.com").statusCode()).as("starting over does not get round it").isEqualTo(429);
        assertThat(confirm(token, newestCode(mail, "ravi@example.com")).statusCode()).isEqualTo(201);
        assertThat(post("/register/resend", "{\"signupToken\":\"nonsense\"}").statusCode()).isEqualTo(410);
    }

    @Test
    void guessingEndsTheSignUp() throws Exception {
        String token = token(register("guess", "guess@example.com"));
        String code = newestCode(mail, "guess@example.com");
        for (int i = 0; i < 9; i++) {
            assertThat(confirm(token, otherThan(code)).statusCode()).isEqualTo(400);
        }
        HttpResponse<String> last = confirm(token, otherThan(code));
        assertThat(last.statusCode()).isEqualTo(410);
        assertThat(last.body()).contains("SIGNUP_ENDED");
        assertThat(confirm(token, code).statusCode()).isEqualTo(410);
        assertThat(users.existsByUsername("guess")).isFalse();
    }

    @Test
    void saysWhenTheMailCannotBeSent() throws Exception {
        doThrow(new MailSendException("no")).when(mail).send(any(SimpleMailMessage.class));
        HttpResponse<String> failed = register("nomail", "nomail@example.com");
        assertThat(failed.statusCode()).isEqualTo(503);
        assertThat(failed.body()).contains("could not send").doesNotContain("signupToken");
        doNothing().when(mail).send(any(SimpleMailMessage.class));
        assertThat(register("nomail", "nomail@example.com").statusCode()).isEqualTo(202);
    }

    @Test
    void anAppWithoutTheCodeStepIsToldWhatToDo() throws Exception {
        HttpResponse<String> old = post("/register", "{\"username\":\"oldapp\",\"email\":\"oldapp@example.com\",\"password\":\"correct horse\"}");
        assertThat(old.statusCode()).isEqualTo(400);
        assertThat(old.body()).contains("eternivity.com");
        verify(mail, never()).send(any(SimpleMailMessage.class));
    }

    // ---- helpers ----

    /** The code in the newest sign-up mail to this address. */
    static String newestCode(JavaMailSender mail, String email) {
        List<String> codes = Mockito.mockingDetails(mail).getInvocations().stream()
                .filter(i -> i.getArguments().length == 1 && i.getArguments()[0] instanceof SimpleMailMessage)
                .map(i -> (SimpleMailMessage) i.getArguments()[0])
                .filter(m -> m.getTo()[0].equals(email) && m.getSubject().endsWith("is your Eternivity code"))
                .map(m -> m.getSubject().substring(0, 6)).toList();
        assertThat(codes).as("sign-up mails to " + email).isNotEmpty();
        assertThat(codes.get(codes.size() - 1)).matches("\\d{6}");
        return codes.get(codes.size() - 1);
    }

    private static String otherThan(String code) {
        return code.equals("000000") ? "000001" : "000000";
    }

    private static String token(HttpResponse<String> answer) {
        Matcher m = Pattern.compile("\"signupToken\":\"([^\"]+)\"").matcher(answer.body());
        assertThat(m.find()).as(answer.body()).isTrue();
        return m.group(1);
    }

    private HttpResponse<String> register(String username, String email) throws Exception {
        return post("/register", "{\"username\":\"" + username + "\",\"email\":\"" + email + "\",\"password\":\"correct horse\",\"emailCode\":true}");
    }

    private HttpResponse<String> confirm(String token, String code) throws Exception {
        return post("/register/verify", "{\"signupToken\":\"" + token + "\",\"code\":\"" + code + "\"}");
    }

    private HttpResponse<String> login(String name) throws Exception {
        return post("/login", "{\"identifier\":\"" + name + "\",\"password\":\"correct horse\"}");
    }

    private HttpResponse<String> post(String path, String body) throws Exception {
        return http.send(request(path).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/auth" + path)).header("CF-Connecting-IP", address);
    }
}
