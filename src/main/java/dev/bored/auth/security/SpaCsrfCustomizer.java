package dev.bored.auth.security;

import dev.bored.common.util.StringUtils;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.configurers.CsrfConfigurer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;

/**
 * CSRF setup for a login page hosted in a separate Angular app: the token lives in a cookie that JavaScript can
 * read ({@code XSRF-TOKEN}), scoped to the parent domain so the app and the auth host both see it, and the form
 * echoes it back as {@code _csrf}. The plain (non-XOR) request handler is used because the raw cookie value is
 * what the form sends.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
public class SpaCsrfCustomizer implements Customizer<CsrfConfigurer<HttpSecurity>> {

    private final String cookieDomain;

    public SpaCsrfCustomizer(String cookieDomain) {
        this.cookieDomain = cookieDomain;
    }

    @Override
    public void customize(CsrfConfigurer<HttpSecurity> csrf) {
        csrf.csrfTokenRepository(cookieRepository(cookieDomain))
                .csrfTokenRequestHandler(new CsrfTokenRequestAttributeHandler());
    }

    static CookieCsrfTokenRepository cookieRepository(String cookieDomain) {
        // Tomcat rejects a cookie domain with a leading dot, which would fail every request through the filter.
        // Browsers treat "example.com" as covering its subdomains, so the dot adds nothing.
        String domain = StringUtils.isBlank(cookieDomain) ? null : cookieDomain.trim().replaceFirst("^\\.+", "");
        CookieCsrfTokenRepository repository = CookieCsrfTokenRepository.withHttpOnlyFalse();
        repository.setCookieCustomizer(cookie -> {
            cookie.sameSite("Lax");
            if (StringUtils.isNotBlank(domain)) {
                cookie.domain(domain);
            }
        });
        return repository;
    }
}
