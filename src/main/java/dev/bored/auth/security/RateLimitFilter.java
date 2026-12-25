package dev.bored.auth.security;

import dev.bored.auth.config.AuthProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

/**
 * Limits how often one caller can hit the endpoints that guess passwords, send email or create a session: the login
 * form, sign-up, verification, resend, password reset, and the start of a Google or GitHub sign-in. It runs before the CSRF and origin
 * checks, so a flood is stopped whether or not each request is otherwise valid. Browser navigations (the login form
 * post, the provider sign-in start) get a redirect back to the Angular page; the JSON endpoints get {@code 429} with
 * {@code Retry-After}. Refusals set the status directly instead of using {@code sendError}, which would be turned into
 * a login redirect by an error dispatch.
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
public class RateLimitFilter extends OncePerRequestFilter {

    private static final String LOGIN_PATH = "/login";
    private static final String SOCIAL_PATH = "/oauth2/authorization/";

    /**
     * A {@code null} method matches any method; a path ending in a slash matches everything under it; anything outside
     * {@code /api/} is a browser navigation.
     */
    private record Rule(String id, HttpMethod method, String path, int limit, Duration window) {

        boolean matches(HttpServletRequest request) {
            String servletPath = request.getServletPath();
            boolean samePath = path.endsWith("/") ? servletPath.startsWith(path) : path.equals(servletPath);
            return samePath && (method == null || method.matches(request.getMethod()));
        }

        boolean isBrowserNavigation() {
            return !path.startsWith("/api/");
        }
    }

    private final RateLimiter limiter;
    private final int trustedProxyHops;
    private final String loginPage;
    private final List<Rule> rules;

    public RateLimitFilter(RateLimiter limiter, AuthProperties properties) {
        AuthProperties.RateLimit limits = properties.rateLimit();
        this.limiter = limiter;
        this.trustedProxyHops = limits.trustedProxyHops();
        this.loginPage = properties.frontendUrl() + LOGIN_PATH;
        this.rules = List.of(
                new Rule("login", HttpMethod.POST, LOGIN_PATH, limits.loginPerMinute(), Duration.ofMinutes(1)),
                new Rule("register", HttpMethod.POST, "/api/register", limits.registerPerHour(), Duration.ofHours(1)),
                new Rule("resend", HttpMethod.POST, "/api/verify-email/resend", limits.resendPerHour(), Duration.ofHours(1)),
                new Rule("verify", HttpMethod.POST, "/api/verify-email", limits.verifyPerHour(), Duration.ofHours(1)),
                new Rule("forgot", HttpMethod.POST, "/api/forgot-password", limits.forgotPerHour(), Duration.ofHours(1)),
                new Rule("reset", HttpMethod.POST, "/api/reset-password", limits.resetPerHour(), Duration.ofHours(1)),
                // Any method: Spring's provider redirect filter answers all of them, so limiting GET alone leaves a way round.
                new Rule("social", null, SOCIAL_PATH, limits.socialPerMinute(), Duration.ofMinutes(1)));
    }

    private Optional<Rule> ruleFor(HttpServletRequest request) {
        return rules.stream().filter(rule -> rule.matches(request)).findFirst();
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return ruleFor(request).isEmpty();
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Rule rule = ruleFor(request).orElseThrow();
        RateLimiter.Decision decision = limiter.tryAcquire(
                rule.id() + ":" + ClientIp.resolve(request, trustedProxyHops), rule.limit(), rule.window());
        if (decision.allowed()) {
            chain.doFilter(request, response);
            return;
        }
        logger.warn("Rate limit reached for " + rule.id());
        response.setHeader("Retry-After", String.valueOf(decision.retryAfter().toSeconds()));
        if (rule.isBrowserNavigation()) {
            response.sendRedirect(loginPage + "?error=throttled");
        } else {
            response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
        }
    }
}
