package dev.bored.auth.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URI;
import java.util.Set;

/**
 * Second line of defence next to the CSRF token: state-changing browser requests to the account API and the login
 * form must come from the Angular app. A request with an {@code Origin} header is accepted only when it equals the
 * app's origin; without {@code Origin}, a browser-sent {@code Sec-Fetch-Site} of anything but same-origin/none is
 * refused. Requests with neither header (curl, server-to-server, tests) are left to the CSRF token.
 * <p>
 * The refusal sets the status directly instead of {@code sendError}: an error dispatch goes back through the
 * security chain and would be turned into a redirect to the login page.
 * </p>
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
public class OriginCheckFilter extends OncePerRequestFilter {

    private static final Set<String> SAFE_METHODS = Set.of(HttpMethod.GET.name(), HttpMethod.HEAD.name(),
            HttpMethod.OPTIONS.name(), HttpMethod.TRACE.name());
    private static final Set<String> TRUSTED_FETCH_SITES = Set.of("same-origin", "none");
    private static final AntPathMatcher PATHS = new AntPathMatcher();

    private final String allowedOrigin;

    /** @param frontendUrl base URL of the Angular app; only its scheme, host and port are used */
    public OriginCheckFilter(String frontendUrl) {
        this.allowedOrigin = originOf(frontendUrl);
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getServletPath();
        boolean guarded = PATHS.match("/api/**", path) || "/login".equals(path);
        return SAFE_METHODS.contains(request.getMethod()) || !guarded;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (isAllowed(request)) {
            chain.doFilter(request, response);
            return;
        }
        logger.warn("Refused a state-changing request from a foreign origin");
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
    }

    private boolean isAllowed(HttpServletRequest request) {
        String origin = request.getHeader("Origin");
        if (origin != null) {
            return allowedOrigin.equalsIgnoreCase(origin);
        }
        String fetchSite = request.getHeader("Sec-Fetch-Site");
        return fetchSite == null || TRUSTED_FETCH_SITES.contains(fetchSite);
    }

    static String originOf(String url) {
        URI uri = URI.create(url);
        return uri.getScheme() + "://" + uri.getAuthority();
    }
}
