package dev.bored.auth.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.DefaultCsrfToken;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class CsrfCookieSupportTest {

    @Test
    void filterLoadsTheDeferredTokenSoTheCookieIsWritten() throws Exception {
        CsrfToken token = mock(CsrfToken.class);
        when(token.getToken()).thenReturn("value");
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(CsrfToken.class.getName(), token);
        FilterChain chain = mock(FilterChain.class);
        MockHttpServletResponse response = new MockHttpServletResponse();

        new CsrfCookieFilter().doFilter(request, response, chain);

        verify(token).getToken();
        verify(chain).doFilter(request, response);
    }

    @Test
    void filterStillContinuesWhenThereIsNoToken() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest();
        FilterChain chain = mock(FilterChain.class);
        MockHttpServletResponse response = new MockHttpServletResponse();

        new CsrfCookieFilter().doFilter(request, response, chain);

        verify(chain).doFilter(request, response);
    }

    @Test
    void cookieIsReadableByScriptsScopedToTheParentDomainWithoutALeadingDotAndLax() {
        CookieCsrfTokenRepository repository = SpaCsrfCustomizer.cookieRepository(".example.test");
        MockHttpServletResponse response = new MockHttpServletResponse();

        repository.saveToken(new DefaultCsrfToken("X-XSRF-TOKEN", "_csrf", "abc"), new MockHttpServletRequest(), response);

        Cookie cookie = response.getCookie("XSRF-TOKEN");
        assertThat(cookie.getValue()).isEqualTo("abc");
        assertThat(cookie.getDomain()).isEqualTo("example.test");
        assertThat(cookie.getAttribute("SameSite")).isEqualTo("Lax");
        assertThat(cookie.isHttpOnly()).isFalse();
    }

    @Test
    void aDomainWithoutALeadingDotIsUsedAsIs() {
        CookieCsrfTokenRepository repository = SpaCsrfCustomizer.cookieRepository("example.test");
        MockHttpServletResponse response = new MockHttpServletResponse();

        repository.saveToken(new DefaultCsrfToken("X-XSRF-TOKEN", "_csrf", "abc"), new MockHttpServletRequest(), response);

        assertThat(response.getCookie("XSRF-TOKEN").getDomain()).isEqualTo("example.test");
    }

    @Test
    void cookieHasNoDomainWhenNoneIsConfigured() {
        CookieCsrfTokenRepository repository = SpaCsrfCustomizer.cookieRepository("");
        MockHttpServletResponse response = new MockHttpServletResponse();

        repository.saveToken(new DefaultCsrfToken("X-XSRF-TOKEN", "_csrf", "abc"), new MockHttpServletRequest(), response);

        assertThat(response.getCookie("XSRF-TOKEN").getDomain()).isNull();
    }
}
