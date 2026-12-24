package dev.bored.auth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class OriginCheckFilterTest {

    private static final String APP = "https://app.test.example";

    private final OriginCheckFilter filter = new OriginCheckFilter(APP + "/some/path");
    private final FilterChain chain = mock(FilterChain.class);

    private MockHttpServletResponse run(String method, String path, String origin, String fetchSite) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest(method, path);
        request.setServletPath(path);
        if (origin != null) {
            request.addHeader("Origin", origin);
        }
        if (fetchSite != null) {
            request.addHeader("Sec-Fetch-Site", fetchSite);
        }
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, chain);
        return response;
    }

    @ParameterizedTest
    @CsvSource({
            "POST, /api/register, https://app.test.example",
            "POST, /login, https://app.test.example",
            "PUT, /api/verify-email, HTTPS://APP.TEST.EXAMPLE"})
    void theAppOriginIsAllowed(String method, String path, String origin) throws Exception {
        MockHttpServletResponse response = run(method, path, origin, null);

        assertThat(response.getStatus()).isEqualTo(200);
        verify(chain).doFilter(any(), any());
    }

    @ParameterizedTest
    @CsvSource({
            "POST, /api/register, https://evil.example",
            "POST, /login, https://app.test.example.evil.example",
            "POST, /login, http://app.test.example",
            "POST, /api/verify-email/resend, null"})
    void anyOtherOriginIsRefusedWithoutAnErrorDispatch(String method, String path, String origin) throws Exception {
        MockHttpServletResponse response = run(method, path, origin, null);

        assertThat(response.getStatus()).isEqualTo(403);
        assertThat(response.getErrorMessage()).isNull();
        verify(chain, never()).doFilter(any(), any());
    }

    @Test
    void withoutOriginACrossSiteBrowserRequestIsRefused() throws Exception {
        assertThat(run("POST", "/api/register", null, "cross-site").getStatus()).isEqualTo(403);
        assertThat(run("POST", "/login", null, "same-site").getStatus()).isEqualTo(403);
    }

    @Test
    void withoutOriginSameOriginAndNonBrowserRequestsFallThroughToTheCsrfToken() throws Exception {
        assertThat(run("POST", "/api/register", null, "same-origin").getStatus()).isEqualTo(200);
        assertThat(run("POST", "/api/register", null, null).getStatus()).isEqualTo(200);
    }

    @Test
    void safeMethodsAndUnguardedPathsAreNotChecked() throws Exception {
        assertThat(run("GET", "/api/csrf", "https://evil.example", null).getStatus()).isEqualTo(200);
        assertThat(run("OPTIONS", "/api/register", "https://evil.example", null).getStatus()).isEqualTo(200);
        assertThat(run("POST", "/oauth2/token", "https://evil.example", null).getStatus()).isEqualTo(200);
    }

    @Test
    void theOriginIsDerivedFromSchemeHostAndPortOnly() {
        assertThat(OriginCheckFilter.originOf("http://localhost:4200/login?x=1")).isEqualTo("http://localhost:4200");
        assertThat(OriginCheckFilter.originOf("https://boredsoftwaredeveloper.xyz")).isEqualTo("https://boredsoftwaredeveloper.xyz");
    }
}
