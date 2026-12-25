package dev.bored.auth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import dev.bored.auth.support.TestAuthProperties;
import jakarta.servlet.FilterChain;
import java.time.Clock;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class RateLimitFilterTest {

    private final FilterChain chain = mock(FilterChain.class);
    private final RateLimitFilter filter = new RateLimitFilter(new SlidingWindowRateLimiter(Clock.systemUTC()), TestAuthProperties.create());

    private MockHttpServletResponse post(String path, String forwardedFor) throws Exception {
        return send("POST", path, forwardedFor);
    }

    private MockHttpServletResponse send(String method, String path, String forwardedFor) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest(method, path);
        request.setServletPath(path);
        if (forwardedFor != null) {
            request.addHeader("X-Forwarded-For", forwardedFor);
        }
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, chain);
        return response;
    }

    @Test
    void theEleventhLoginPostInAMinuteIsRedirectedBackToTheAngularPageWithAThrottledError() throws Exception {
        for (int attempt = 0; attempt < 10; attempt++) {
            assertThat(post("/login", "203.0.113.7").getStatus()).isEqualTo(200);
        }

        MockHttpServletResponse refused = post("/login", "203.0.113.7");

        assertThat(refused.getStatus()).isEqualTo(302);
        assertThat(refused.getRedirectedUrl()).isEqualTo("https://app.test.example/login?error=throttled");
        assertThat(refused.getHeader("Retry-After")).isNotBlank();
        verify(chain, times(10)).doFilter(any(), any());
    }

    @Test
    void jsonEndpointsGetA429WithRetryAfterAndNoErrorDispatch() throws Exception {
        for (int attempt = 0; attempt < 5; attempt++) {
            assertThat(post("/api/register", "203.0.113.7").getStatus()).isEqualTo(200);
        }

        MockHttpServletResponse refused = post("/api/register", "203.0.113.7");

        assertThat(refused.getStatus()).isEqualTo(429);
        assertThat(refused.getErrorMessage()).isNull();
        assertThat(Long.parseLong(refused.getHeader("Retry-After"))).isPositive();
    }

    @Test
    void aSpoofedLeftmostAddressDoesNotGiveAFreshBudget() throws Exception {
        for (int attempt = 0; attempt < 5; attempt++) {
            post("/api/verify-email/resend", "9.9.9." + attempt + ", 203.0.113.7");
        }

        assertThat(post("/api/verify-email/resend", "1.2.3.4, 203.0.113.7").getStatus()).isEqualTo(429);
    }

    @Test
    void differentCallersAndDifferentEndpointsHaveSeparateBudgets() throws Exception {
        for (int attempt = 0; attempt < 5; attempt++) {
            post("/api/register", "203.0.113.7");
        }

        assertThat(post("/api/register", "203.0.113.7").getStatus()).isEqualTo(429);
        assertThat(post("/api/register", "198.51.100.1").getStatus()).isEqualTo(200);
        assertThat(post("/api/verify-email/resend", "203.0.113.7").getStatus()).isEqualTo(200);
        assertThat(post("/login", "203.0.113.7").getStatus()).isEqualTo(200);
    }

    @Test
    void getRequestsAndOtherPathsAreNeverLimited() throws Exception {
        for (int attempt = 0; attempt < 50; attempt++) {
            MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/csrf");
            request.setServletPath("/api/csrf");
            MockHttpServletResponse response = new MockHttpServletResponse();
            filter.doFilter(request, response, chain);
            assertThat(response.getStatus()).isEqualTo(200);
            assertThat(post("/oauth2/token", "203.0.113.7").getStatus()).isEqualTo(200);
        }
    }

    @Test
    void startingAProviderSignInIsLimitedWhicheverProviderAndMethodAndSendsTheBrowserBack() throws Exception {
        for (int attempt = 0; attempt < 10; attempt++) {
            assertThat(send("GET", "/oauth2/authorization/google", "203.0.113.7").getStatus()).isEqualTo(200);
            assertThat(send("POST", "/oauth2/authorization/github", "203.0.113.7").getStatus()).isEqualTo(200);
        }

        MockHttpServletResponse refused = send("GET", "/oauth2/authorization/google", "203.0.113.7");

        assertThat(refused.getStatus()).isEqualTo(302);
        assertThat(refused.getRedirectedUrl()).isEqualTo("https://app.test.example/login?error=throttled");
        assertThat(refused.getHeader("Retry-After")).isNotBlank();
        assertThat(send("POST", "/oauth2/authorization/github", "203.0.113.7").getStatus()).isEqualTo(302);
        assertThat(send("GET", "/oauth2/authorization/google", "198.51.100.1").getStatus()).isEqualTo(200);
    }

    @Test
    void theProviderCallbackIsNeverLimitedSoARealSignInCannotBeBlockedHalfway() throws Exception {
        for (int attempt = 0; attempt < 50; attempt++) {
            assertThat(send("GET", "/login/oauth2/code/google", "203.0.113.7").getStatus()).isEqualTo(200);
        }
    }

    @Test
    void forgotPasswordIsLimitedToFivePerHourAndResetToThirty() throws Exception {
        for (int attempt = 0; attempt < 5; attempt++) {
            assertThat(post("/api/forgot-password", "203.0.113.7").getStatus()).isEqualTo(200);
        }
        for (int attempt = 0; attempt < 30; attempt++) {
            assertThat(post("/api/reset-password", "203.0.113.7").getStatus()).isEqualTo(200);
        }

        assertThat(post("/api/forgot-password", "203.0.113.7").getStatus()).isEqualTo(429);
        assertThat(post("/api/reset-password", "203.0.113.7").getStatus()).isEqualTo(429);
        assertThat(post("/api/forgot-password", "198.51.100.1").getStatus()).isEqualTo(200);
    }

    @Test
    void callersWithoutAForwardedHeaderAreKeyedByTheConnectionAddress() throws Exception {
        for (int attempt = 0; attempt < 5; attempt++) {
            post("/api/register", null);
        }

        assertThat(post("/api/register", null).getStatus()).isEqualTo(429);
    }
}
