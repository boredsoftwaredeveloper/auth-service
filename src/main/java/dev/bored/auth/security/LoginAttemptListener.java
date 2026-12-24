package dev.bored.auth.security;

import dev.bored.auth.config.AuthProperties;
import dev.bored.auth.repository.UserAccountRepository;
import dev.bored.common.util.StringUtils;
import lombok.RequiredArgsConstructor;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.util.Locale;
import java.util.UUID;

/**
 * Account lockout. Each wrong password counts against the account; reaching the limit locks it for a while.
 * Attempts against an already locked account are rejected before the password is checked, so they never extend a
 * lock. A successful sign-in clears the counter and records the time. Unknown emails update nothing.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Component
@RequiredArgsConstructor
public class LoginAttemptListener {

    private final UserAccountRepository accounts;
    private final AuthProperties properties;
    private final Clock clock;

    @EventListener
    public void onBadCredentials(AuthenticationFailureBadCredentialsEvent event) {
        String email = event.getAuthentication().getName();
        if (StringUtils.isBlank(email)) {
            return;
        }
        AuthProperties.Accounts policy = properties.accounts();
        accounts.recordFailedLogin(email.trim().toLowerCase(Locale.ROOT), policy.maxFailedLogins(),
                clock.instant().plus(policy.lockDuration()));
    }

    @EventListener
    public void onSuccess(AuthenticationSuccessEvent event) {
        if (event.getAuthentication().getPrincipal() instanceof UserDetails user) {
            accounts.recordSuccessfulLogin(UUID.fromString(user.getUsername()), clock.instant());
        }
    }
}
