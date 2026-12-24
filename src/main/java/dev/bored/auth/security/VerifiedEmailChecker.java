package dev.bored.auth.security;

import dev.bored.auth.repository.UserAccountRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsChecker;
import org.springframework.stereotype.Component;

import java.util.UUID;

/**
 * Post-authentication check: refuses sign-in for accounts whose email address is not verified. Spring runs it only
 * after the password matched (the pre-authentication checks run before), which is what keeps this answer from
 * leaking whether an address is registered. The principal's username is the account id.
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
@Component
@RequiredArgsConstructor
public class VerifiedEmailChecker implements UserDetailsChecker {

    private final UserAccountRepository accounts;

    @Override
    public void check(UserDetails user) {
        boolean verified = accounts.findById(UUID.fromString(user.getUsername()))
                .map(account -> account.getEmailVerifiedAt() != null)
                .orElse(false);
        if (!verified) {
            throw new EmailNotVerifiedException();
        }
    }
}
