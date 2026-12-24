package dev.bored.auth;

import static org.assertj.core.api.Assertions.assertThat;

import dev.bored.auth.support.AbstractIntegrationTest;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.TestPropertySource;

/**
 * Runs with the production-style, dotted cookie domain over a real servlet container. Tomcat rejects a cookie
 * domain with a leading dot, which once made every request fail and bounce to the login page; mock responses and
 * MockMvc do not enforce that rule, so this needs real HTTP.
 */
@TestPropertySource(properties = "bored.auth.cookie-domain=.boredsoftwaredeveloper.xyz")
class CookieDomainIT extends AbstractIntegrationTest {

    @LocalServerPort
    private int port;

    private HttpResponse<String> get(String path) throws Exception {
        HttpClient http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
        return http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path)).GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void publicRoutesStillWorkWithADottedCookieDomain() throws Exception {
        HttpResponse<String> health = get("/actuator/health");

        assertThat(health.statusCode()).isEqualTo(200);
        assertThat(health.headers().firstValue("Location")).isEmpty();
    }

    @Test
    void theCsrfCookieIsScopedToTheParentDomainWithoutTheDot() throws Exception {
        HttpResponse<String> csrf = get("/api/csrf");

        assertThat(csrf.statusCode()).isEqualTo(204);
        assertThat(csrf.headers().allValues("Set-Cookie")).singleElement().satisfies(cookie ->
                assertThat(cookie).startsWith("XSRF-TOKEN=").contains("Domain=boredsoftwaredeveloper.xyz").contains("SameSite=Lax")
                        .doesNotContain("HttpOnly"));
    }
}
