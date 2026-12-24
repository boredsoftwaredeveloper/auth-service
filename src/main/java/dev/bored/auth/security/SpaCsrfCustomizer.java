package dev.bored.auth.security;

import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.configurers.CsrfConfigurer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;

/**
 * Double-submit CSRF protection for a login page and account API that live on a different host than the Angular
 * app (same site, different origin).
 * <p>
 * The cookie is host-only (no {@code Domain}), {@code Path=/}, {@code Secure}, {@code HttpOnly} and carries the
 * {@code __Host-} prefix, so a browser refuses to let a sibling subdomain set or overwrite it, which a
 * parent-domain cookie cannot prevent. JavaScript never reads the cookie: the app gets the token value from
 * {@code GET /api/csrf} and sends it back in a header or in the {@code _csrf} form field, while the browser
 * attaches the cookie itself. The plain (non-XOR) request handler is used because the raw value is what is sent.
 * </p>
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
public class SpaCsrfCustomizer implements Customizer<CsrfConfigurer<HttpSecurity>> {

    private final String cookieName;

    public SpaCsrfCustomizer(String cookieName) {
        this.cookieName = cookieName;
    }

    @Override
    public void customize(CsrfConfigurer<HttpSecurity> csrf) {
        csrf.csrfTokenRepository(cookieRepository(cookieName))
                .csrfTokenRequestHandler(new CsrfTokenRequestAttributeHandler());
    }

    static CookieCsrfTokenRepository cookieRepository(String cookieName) {
        CookieCsrfTokenRepository repository = new CookieCsrfTokenRepository();
        repository.setCookieName(cookieName);
        repository.setCookieCustomizer(cookie -> cookie.sameSite("Lax").path("/"));
        return repository;
    }
}
