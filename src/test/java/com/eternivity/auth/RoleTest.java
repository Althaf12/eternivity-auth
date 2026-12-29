package com.eternivity.auth;

import ch.vorburger.mariadb4j.DB;
import ch.vorburger.mariadb4j.DBConfigurationBuilder;
import com.eternivity.auth.entity.User;
import com.eternivity.auth.repository.UserRepository;
import com.eternivity.auth.security.JwtTokenProvider;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/** Only the accounts named in the server's settings are admins; everyone else is a user. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class RoleTest {

    private static final String ADMIN_ID = "3f0c6f0e-6f3c-4a43-9d0b-0c1f5f6a7b8c";

    @Autowired
    UserRepository users;
    @Autowired
    JwtTokenProvider tokens;
    @Autowired
    JdbcTemplate db;
    @MockitoBean
    JavaMailSender mail;
    @LocalServerPort
    int port;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) throws Exception {
        DB db = DB.newEmbeddedDB(DBConfigurationBuilder.newBuilder().setPort(0).build());
        db.start();
        db.createDB("role_test");
        String url = "jdbc:mysql://localhost:" + db.getConfiguration().getPort() + "/role_test?useSSL=false&allowPublicKeyRetrieval=true";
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
        registry.add("app.admin.user-ids", () -> " " + ADMIN_ID.toUpperCase() + " ,");
        registry.add("mfa.encryption-key", () -> "test-only-mfa-key");
        registry.add("app.password-reset.token-expiry-minutes", () -> 30);
        registry.add("app.password-reset.frontend-url", () -> "http://portal.test/reset-password");
    }

    @Test
    void onlyTheConfiguredAccountIsAnAdmin() throws Exception {
        assertThat(me(account(ADMIN_ID, "owner"))).contains("\"role\":\"ADMIN\"");
        assertThat(me(account(UUID.randomUUID().toString(), "owner2")))
                .contains("\"role\":\"USER\"").doesNotContain("ADMIN");
    }

    private User account(String id, String name) {
        db.update("INSERT INTO users (user_id, username, email, created_at, mfa_enabled) VALUES (?, ?, ?, NOW(), 0)",
                id, name, name + "@example.com");
        User user = users.findByUsername(name).orElseThrow();
        user.setSubscriptions(null); // loaded lazily, which would need a transaction
        return user;
    }

    private String me(User user) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/auth/me"))
                .header("Authorization", "Bearer " + tokens.generateAccessToken(user)).build();
        HttpResponse<String> answer = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
        assertThat(answer.statusCode()).as(answer.body()).isEqualTo(200);
        return answer.body();
    }
}
