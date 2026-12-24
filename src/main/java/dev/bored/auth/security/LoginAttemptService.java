package dev.bored.auth.security;

import dev.bored.auth.config.AuthProperties;
import dev.bored.auth.repository.UserAccountRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.util.Locale;
import java.util.UUID;

/**
 * Applies the sign-in counters to an account. The account row is read with a write lock, so parallel attempts for
 * the same account are applied one after the other and no wrong password is lost from the count.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Service
@RequiredArgsConstructor
public class LoginAttemptService {

    private final UserAccountRepository accounts;
    private final AuthProperties properties;
    private final Clock clock;

    /** Counts a wrong password against the email; unknown emails are ignored. */
    @Transactional
    public void recordFailure(String email) {
        AuthProperties.Accounts policy = properties.accounts();
        accounts.findWithLockByEmail(email.trim().toLowerCase(Locale.ROOT))
                .ifPresent(account -> account.registerFailedLogin(policy.maxFailedLogins(), clock.instant().plus(policy.lockDuration())));
    }

    /** Clears the failures and any lock after a successful sign-in. */
    @Transactional
    public void recordSuccess(UUID accountId) {
        accounts.findWithLockById(accountId).ifPresent(account -> account.registerSuccessfulLogin(clock.instant()));
    }
}
