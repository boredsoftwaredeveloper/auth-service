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
 * Limits how often one caller can hit the endpoints that guess passwords or send email: the login form, sign-up,
 * verification and resend. It runs before the CSRF and origin checks, so a flood is stopped whether or not each
 * request is otherwise valid. The login form gets a redirect back to the Angular page (it is a native form post);
 * the JSON endpoints get {@code 429} with {@code Retry-After}. Refusals set the status directly instead of using
 * {@code sendError}, which would be turned into a login redirect by an error dispatch.
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
public class RateLimitFilter extends OncePerRequestFilter {

    private static final String LOGIN_PATH = "/login";

    private record Rule(String id, String path, int limit, Duration window) {
    }

    private final SlidingWindowRateLimiter limiter;
    private final int trustedProxyHops;
    private final String loginPage;
    private final List<Rule> rules;

    public RateLimitFilter(SlidingWindowRateLimiter limiter, AuthProperties properties) {
        AuthProperties.RateLimit limits = properties.rateLimit();
        this.limiter = limiter;
        this.trustedProxyHops = limits.trustedProxyHops();
        this.loginPage = properties.frontendUrl() + LOGIN_PATH;
        this.rules = List.of(
                new Rule("login", LOGIN_PATH, limits.loginPerMinute(), Duration.ofMinutes(1)),
                new Rule("register", "/api/register", limits.registerPerHour(), Duration.ofHours(1)),
                new Rule("resend", "/api/verify-email/resend", limits.resendPerHour(), Duration.ofHours(1)),
                new Rule("verify", "/api/verify-email", limits.verifyPerHour(), Duration.ofHours(1)));
    }

    private Optional<Rule> ruleFor(HttpServletRequest request) {
        if (!HttpMethod.POST.matches(request.getMethod())) {
            return Optional.empty();
        }
        return rules.stream().filter(rule -> rule.path().equals(request.getServletPath())).findFirst();
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return ruleFor(request).isEmpty();
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Rule rule = ruleFor(request).orElseThrow();
        SlidingWindowRateLimiter.Decision decision = limiter.tryAcquire(
                rule.id() + ":" + ClientIp.resolve(request, trustedProxyHops), rule.limit(), rule.window());
        if (decision.allowed()) {
            chain.doFilter(request, response);
            return;
        }
        logger.warn("Rate limit reached for " + rule.id());
        response.setHeader("Retry-After", String.valueOf(decision.retryAfter().toSeconds()));
        if (LOGIN_PATH.equals(rule.path())) {
            response.sendRedirect(loginPage + "?error=throttled");
        } else {
            response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
        }
    }
}
