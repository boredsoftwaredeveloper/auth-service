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
 * Real-HTTP check that the limiter sits in front of the whole chain and keys on the address the proxy appended, not
 * on what the client claims. Low limits in this context only; the other integration tests run with them raised.
 */
@TestPropertySource(properties = {
        "bored.auth.rate-limit.login-per-minute=3",
        "bored.auth.rate-limit.resend-per-hour=2",
        "bored.auth.rate-limit.social-per-minute=2"
})
class RateLimitIT extends AbstractIntegrationTest {

    @LocalServerPort
    private int port;

    private final HttpClient http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();

    private HttpResponse<String> post(String path, String body, String contentType, String forwardedFor) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("Content-Type", contentType).header("X-Forwarded-For", forwardedFor)
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> startProviderSignIn(String forwardedFor) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/oauth2/authorization/github"))
                .header("X-Forwarded-For", forwardedFor).GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> loginFrom(String forwardedFor) throws Exception {
        return post("/login", "username=nobody%40test.example&password=wrong", "application/x-www-form-urlencoded", forwardedFor);
    }

    @Test
    void loginAttemptsBeyondTheLimitAreRedirectedToTheThrottledPageEvenIfTheClientForgesTheLeftOfTheHeader() throws Exception {
        for (int attempt = 0; attempt < 3; attempt++) {
            HttpResponse<String> allowed = loginFrom("7.7.7." + attempt + ", 203.0.113.50");
            assertThat(allowed.headers().firstValue("Location").orElse("")).doesNotContain("throttled");
        }

        HttpResponse<String> refused = loginFrom("8.8.8.8, 203.0.113.50");

        assertThat(refused.statusCode()).isEqualTo(302);
        assertThat(refused.headers().firstValue("Location")).contains(FRONTEND_URL + "/login?error=throttled");
        assertThat(refused.headers().firstValue("Retry-After")).isPresent();
    }

    @Test
    void anotherCallerStillHasItsOwnBudget() throws Exception {
        for (int attempt = 0; attempt < 4; attempt++) {
            loginFrom("203.0.113.61");
        }

        HttpResponse<String> other = loginFrom("203.0.113.62");

        assertThat(other.headers().firstValue("Location").orElse("")).doesNotContain("throttled");
    }

    @Test
    void startingAProviderSignInBeyondTheLimitIsRedirectedToTheThrottledPage() throws Exception {
        for (int attempt = 0; attempt < 2; attempt++) {
            assertThat(startProviderSignIn("203.0.113.80").headers().firstValue("Location").orElse("")).doesNotContain("throttled");
        }

        HttpResponse<String> refused = startProviderSignIn("203.0.113.80");

        assertThat(refused.statusCode()).isEqualTo(302);
        assertThat(refused.headers().firstValue("Location")).contains(FRONTEND_URL + "/login?error=throttled");
        assertThat(refused.headers().firstValue("Retry-After")).isPresent();
    }

    @Test
    void jsonEndpointsAnswer429WithRetryAfterBeforeAnyCsrfCheck() throws Exception {
        for (int attempt = 0; attempt < 2; attempt++) {
            post("/api/verify-email/resend", "{\"email\":\"a@test.example\"}", "application/json", "203.0.113.70");
        }

        HttpResponse<String> refused = post("/api/verify-email/resend", "{\"email\":\"a@test.example\"}", "application/json", "203.0.113.70");

        assertThat(refused.statusCode()).isEqualTo(429);
        assertThat(refused.headers().firstValue("Retry-After")).isPresent();
    }
}
