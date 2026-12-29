package com.eternivity.auth;

import ch.vorburger.mariadb4j.DB;
import ch.vorburger.mariadb4j.DBConfigurationBuilder;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/** Metrics are for the private dashboard: only on the management port, never on the port the internet reaches. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class MetricsPortTest {

    private static final String SECRET = "test-only-secret-that-is-long-enough-for-hmac-signing!!";

    @LocalServerPort
    int port;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) throws Exception {
        DB db = DB.newEmbeddedDB(DBConfigurationBuilder.newBuilder().setPort(0).build());
        db.start();
        db.createDB("metrics_test");
        String url = "jdbc:mysql://localhost:" + db.getConfiguration().getPort() + "/metrics_test?useSSL=false&allowPublicKeyRetrieval=true";
        registry.add("spring.datasource.url", () -> url);
        registry.add("spring.datasource.username", () -> "root");
        registry.add("spring.datasource.password", () -> "");
        registry.add("spring.jpa.hibernate.ddl-auto", () -> "create");
        registry.add("spring.cloud.vault.enabled", () -> false);
        registry.add("jwt.secret", () -> SECRET);
        registry.add("spring.mail.host", () -> "localhost");
        registry.add("spring.mail.port", () -> "1");
        registry.add("jwt.access-token.expiration", () -> 900_000);
        registry.add("jwt.refresh-token.expiration", () -> 604_800_000);
        registry.add("app.cookie.domain", () -> "localhost");
        registry.add("app.cookie.secure", () -> false);
        registry.add("mfa.encryption-key", () -> "test-only-mfa-key");
        registry.add("app.password-reset.token-expiry-minutes", () -> 30);
        registry.add("app.password-reset.frontend-url", () -> "http://portal.test/reset-password");
    }
    @Value("${local.management.port}")
    int managementPort;

    private final HttpClient client = HttpClient.newHttpClient();

    private HttpResponse<String> fetch(int onPort, String path, boolean signedIn) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + onPort + path));
        if (signedIn) {
            b.header("Cookie", "access_token=" + Jwts.builder().subject(UUID.randomUUID().toString()).claim("type", "access")
                    .expiration(new Date(System.currentTimeMillis() + 600_000))
                    .signWith(Keys.hmacShaKeyFor(SECRET.getBytes(StandardCharsets.UTF_8))).compact());
        }
        return client.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void theAppPortDoesNotServeThem() throws Exception {
        assertThat(managementPort).isNotEqualTo(port);
        for (String path : new String[]{"/actuator", "/actuator/health", "/actuator/prometheus", "/actuator/env"}) {
            for (boolean signedIn : new boolean[]{false, true}) {
                HttpResponse<String> r = fetch(port, path, signedIn);
                assertThat(r.statusCode()).as(path + ", signed in: " + signedIn).isIn(401, 404);
                assertThat(r.body()).doesNotContain("jvm_memory");
            }
        }
    }

    @Test
    void theManagementPortServesOnlyHealthAndMetrics() throws Exception {
        String id = UUID.randomUUID().toString();
        assertThat(fetch(port, "/api/auth/unknown/" + id, true).headers().firstValue("X-Request-Id")).isPresent();

        HttpResponse<String> metrics = fetch(managementPort, "/actuator/prometheus", false);
        assertThat(metrics.statusCode()).isEqualTo(200);
        assertThat(metrics.body()).contains("http_server_requests_seconds_bucket{application=\"eternivity-auth\"", "hikaricp_connections_active{")
                .doesNotContain(id);
        assertThat(fetch(managementPort, "/actuator/health", false).statusCode()).isEqualTo(200);
        assertThat(fetch(managementPort, "/actuator/env", false).statusCode()).isIn(401, 404);
    }
}
