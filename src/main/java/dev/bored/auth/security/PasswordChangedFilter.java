package dev.bored.auth.security;

import dev.bored.auth.service.PasswordEpochs;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.core.userdetails.User;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/**
 * Ends a sign-in session on the auth server that began before the account's last password reset, so a login cookie
 * someone else holds stops working when the owner resets the password. The request carries on as anonymous: an
 * authorize request is sent to the login page, and the next sign-in starts a session that is newer than the reset.
 * <p>
 * Sessions cannot be listed per user (they live in Redis without an index), so the check happens when the session is
 * used. It compares the moment of sign-in ({@link AuthenticatedAtStrategy}) with {@link PasswordEpochs}, which is cached
 * for a short time, so a normal request does not read the database. A session without the attribute counts as signed in
 * before the reset; it only matters once the account has been reset at all.
 * </p>
 *
 * @author Bored Software Developer
 * @since 2026-12-25
 */
@RequiredArgsConstructor
public class PasswordChangedFilter extends OncePerRequestFilter {

    private final PasswordEpochs epochs;
    private final SecurityContextHolderStrategy holder = SecurityContextHolder.getContextHolderStrategy();

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Authentication authentication = holder.getContext().getAuthentication();
        if (isSignedInUser(authentication) && signedInBeforeLastReset(authentication, request)) {
            logger.info("Ended a sign-in session that began before the password was reset");
            HttpSession session = request.getSession(false);
            if (session != null) {
                session.invalidate();
            }
            holder.clearContext();
        }
        chain.doFilter(request, response);
    }

    /** Only the person signed in through a login filter; client authentication and bearer tokens are left alone. */
    private static boolean isSignedInUser(Authentication authentication) {
        return authentication instanceof UsernamePasswordAuthenticationToken && authentication.isAuthenticated()
                && authentication.getPrincipal() instanceof User;
    }

    private boolean signedInBeforeLastReset(Authentication authentication, HttpServletRequest request) {
        UUID accountId;
        try {
            accountId = UUID.fromString(authentication.getName());
        } catch (IllegalArgumentException e) {
            return false;
        }
        Optional<Instant> changedAt = epochs.passwordChangedAt(accountId);
        if (changedAt.isEmpty()) {
            return false;
        }
        HttpSession session = request.getSession(false);
        Instant signedInAt = session == null ? null : (Instant) session.getAttribute(AuthenticatedAtStrategy.ATTRIBUTE);
        return signedInAt == null || signedInAt.isBefore(changedAt.get());
    }
}
