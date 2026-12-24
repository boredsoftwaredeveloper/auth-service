package dev.bored.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.bored.auth.support.AbstractIntegrationTest;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.TestPropertySource;

/**
 * Real-HTTP checks of the cookies and the origin rule. MockMvc does not enforce cookie rules or run the servlet
 * container's header handling, which once let a broken cookie setting bounce every request to the login page
 * unnoticed. {@code X-Forwarded-Proto: https} stands in for Cloud Run's TLS termination, which is what makes the
 * cookies {@code Secure}.
 */
@TestPropertySource(properties = "bored.auth.frontend-url=" + CsrfCookieIT.APP)
class CsrfCookieIT extends AbstractIntegrationTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String CSRF_COOKIE = "__Host-XSRF-TOKEN";
    /** One of the origins the shared CORS configuration allows, so the origin rule is what these tests exercise. */
    static final String APP = "https://boredsoftwaredeveloper.xyz";

    @LocalServerPort
    private int port;

    private final HttpClient http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();

    private HttpResponse<String> get(String path) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("X-Forwarded-Proto", "https").GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> postJson(String path, String body, String origin, String csrfToken) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("X-Forwarded-Proto", "https").header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body));
        if (origin != null) {
            request.header("Origin", origin);
        }
        if (csrfToken != null) {
            request.header("Cookie", CSRF_COOKIE + "=" + csrfToken).header("X-XSRF-TOKEN", csrfToken);
        }
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private String freshToken() throws Exception {
        return JSON.readTree(get("/api/csrf").body()).get("token").asText();
    }

    @Test
    void publicRoutesWorkAndDoNotRedirectToTheLoginPage() throws Exception {
        HttpResponse<String> health = get("/actuator/health");

        assertThat(health.statusCode()).isEqualTo(200);
        assertThat(health.headers().firstValue("Location")).isEmpty();
    }

    @Test
    void theCsrfEndpointReturnsTheTokenAndSetsAHostOnlyHttpOnlySecureCookie() throws Exception {
        HttpResponse<String> csrf = get("/api/csrf");

        assertThat(csrf.statusCode()).isEqualTo(200);
        JsonNode body = JSON.readTree(csrf.body());
        assertThat(body.get("headerName").asText()).isEqualTo("X-XSRF-TOKEN");
        assertThat(body.get("parameterName").asText()).isEqualTo("_csrf");
        String token = body.get("token").asText();
        assertThat(token).isNotBlank();
        assertThat(csrf.headers().firstValue("Cache-Control").orElse("")).contains("no-store");
        assertThat(csrf.headers().allValues("Set-Cookie")).singleElement().satisfies(cookie -> {
            assertThat(cookie).startsWith(CSRF_COOKIE + "=" + token);
            assertThat(cookie).contains("Path=/").contains("Secure").contains("HttpOnly").contains("SameSite=Lax");
            assertThat(cookie).doesNotContain("Domain=");
        });
    }

    @Test
    void theSessionCookieIsHostOnlyHttpOnlySecureAndLax() throws Exception {
        String challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        HttpResponse<String> authorize = get("/oauth2/authorize?response_type=code&client_id=" + CLIENT_ID + "&scope=openid&state=s"
                + "&redirect_uri=" + URLEncoder.encode(REDIRECT_URI, StandardCharsets.UTF_8)
                + "&code_challenge=" + challenge + "&code_challenge_method=S256");

        assertThat(authorize.statusCode()).isEqualTo(302);
        assertThat(authorize.headers().allValues("Set-Cookie")).anySatisfy(cookie -> {
            assertThat(cookie).startsWith("__Host-SESSION=");
            assertThat(cookie).contains("Path=/").contains("Secure").contains("HttpOnly").contains("SameSite=Lax");
            assertThat(cookie).doesNotContain("Domain=");
        });
    }

    @Test
    void aStateChangingRequestFromAForeignOriginIsRefusedEvenWithAValidToken() throws Exception {
        String token = freshToken();

        HttpResponse<String> response = postJson("/api/verify-email", "{\"token\":\"nope\"}", "https://evil.example", token);

        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.headers().firstValue("Location")).isEmpty();
    }

    @Test
    void theAppOriginWithAValidTokenGetsPastTheOriginAndCsrfChecks() throws Exception {
        String token = freshToken();

        HttpResponse<String> response = postJson("/api/verify-email", "{\"token\":\"nope\"}", APP, token);

        assertThat(response.statusCode()).isEqualTo(400);
    }

    @Test
    void theAppOriginWithoutATokenIsStillRejectedByCsrf() throws Exception {
        HttpResponse<String> response = postJson("/api/verify-email", "{\"token\":\"nope\"}", APP, null);

        assertThat(response.statusCode()).isNotEqualTo(400).isNotEqualTo(204);
    }
}
