package dev.bored.auth.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.session.SessionAuthenticationStrategy;

import java.time.Clock;
import java.time.Instant;

/**
 * Records, in the session a sign-in creates, the moment the person signed in. {@link PasswordChangedFilter} compares it
 * with the account's last password reset. It runs for every kind of sign-in that goes through a login filter (the form
 * and Google or GitHub), and the attribute survives the change of session id that follows.
 * <p>
 * The moment of sign-in is not the moment the session was created: a session can start earlier (the saved authorize
 * request) and be signed in later, which is why the session's own creation time is not used.
 * </p>
 *
 * @author Bored Software Developer
 * @since 2026-12-25
 */
@RequiredArgsConstructor
public class AuthenticatedAtStrategy implements SessionAuthenticationStrategy {

    /** Session attribute holding the {@link Instant} of the sign-in. */
    public static final String ATTRIBUTE = "bored.auth.authenticatedAt";

    private final Clock clock;

    @Override
    public void onAuthentication(Authentication authentication, HttpServletRequest request, HttpServletResponse response) {
        request.getSession().setAttribute(ATTRIBUTE, clock.instant());
    }
}
