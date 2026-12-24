package dev.bored.auth.security;

import dev.bored.common.util.StringUtils;
import lombok.RequiredArgsConstructor;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import java.util.UUID;

/**
 * Feeds sign-in results into {@link LoginAttemptService}: each wrong password counts against the account, and a
 * successful sign-in clears the count. Attempts against an already locked account are rejected before the password
 * is checked, so they never reach this listener and never extend a lock.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Component
@RequiredArgsConstructor
public class LoginAttemptListener {

    private final LoginAttemptService loginAttempts;

    @EventListener
    public void onBadCredentials(AuthenticationFailureBadCredentialsEvent event) {
        String email = event.getAuthentication().getName();
        if (StringUtils.isNotBlank(email)) {
            loginAttempts.recordFailure(email);
        }
    }

    @EventListener
    public void onSuccess(AuthenticationSuccessEvent event) {
        if (event.getAuthentication().getPrincipal() instanceof UserDetails user) {
            loginAttempts.recordSuccess(UUID.fromString(user.getUsername()));
        }
    }
}
