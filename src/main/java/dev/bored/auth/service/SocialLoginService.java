package dev.bored.auth.service;

import dev.bored.auth.domain.AccountStatus;
import dev.bored.auth.domain.EmailTokenPurpose;
import dev.bored.auth.domain.FederatedIdentity;
import dev.bored.auth.domain.FederatedIdentityId;
import dev.bored.auth.domain.Role;
import dev.bored.auth.domain.UserAccount;
import dev.bored.auth.repository.CredentialRepository;
import dev.bored.auth.repository.EmailTokenRepository;
import dev.bored.auth.repository.FederatedIdentityRepository;
import dev.bored.auth.repository.UserAccountRepository;
import dev.bored.auth.service.SocialLoginException.Reason;
import dev.bored.common.util.StringUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.Instant;
import java.util.Locale;
import java.util.Set;

/**
 * Decides which account a provider sign-in belongs to, creating or linking one when it is the first time.
 * <p>
 * The rules, in order:
 * </p>
 * <ol>
 *   <li>A provider identity that is already linked signs in as its account.</li>
 *   <li>Otherwise the provider must vouch for the email address (a missing or unverified one is refused).</li>
 *   <li>An existing account with that address gets the identity linked. If nobody ever verified that address, the
 *       provider has now proved the real owner is here, so the account becomes verified <em>and its password is
 *       removed</em>: whoever pre-registered the address with a password only they know must not keep access (the
 *       same reasoning as {@link RegistrationService}).</li>
 *   <li>With no account for the address, a new one is created with the {@code USER} role only and no password.</li>
 * </ol>
 * <p>
 * A disabled or locked account never signs in this way. A temporary lock from wrong passwords does not apply: it
 * guards password guessing, and this sign-in uses no password.
 * </p>
 *
 * @author Bored Software Developer
 * @since 2026-12-25
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SocialLoginService {

    private final UserAccountRepository accounts;
    private final CredentialRepository credentials;
    private final FederatedIdentityRepository identities;
    private final EmailTokenRepository tokens;
    private final Clock clock;
    private final TransactionTemplate transactions;
    private final PasswordEpochs epochs;

    /**
     * Returns the account the profile signs in as.
     *
     * @throws SocialLoginException when the sign-in must be refused
     */
    public UserAccount signIn(SocialProfile profile) {
        UserAccount account;
        try {
            account = transactions.execute(status -> resolve(profile));
        } catch (DataIntegrityViolationException e) {
            // Two first sign-ins raced to create the same account or identity. The rows exist now, so look again.
            log.debug("Concurrent first social sign-in; resolving again");
            account = transactions.execute(status -> resolve(profile));
        }
        // The sign-in is checked against the last password reset: hand that check the value just read.
        epochs.remember(account.getId(), account.getPasswordChangedAt());
        return account;
    }

    private UserAccount resolve(SocialProfile profile) {
        Instant now = clock.instant();
        FederatedIdentityId key = new FederatedIdentityId(profile.provider().id(), profile.subject());
        UserAccount account = identities.findById(key)
                .map(identity -> accounts.findById(identity.getUserId())
                        .orElseThrow(() -> new SocialLoginException(Reason.ACCOUNT_UNAVAILABLE)))
                .orElseGet(() -> linkFirstSignIn(profile, key, now));
        requireActive(account);
        account.setLastLoginAt(now);
        return account;
    }

    private UserAccount linkFirstSignIn(SocialProfile profile, FederatedIdentityId key, Instant now) {
        if (!profile.emailVerified() || StringUtils.isBlank(profile.email())) {
            throw new SocialLoginException(Reason.EMAIL_NOT_VERIFIED);
        }
        String email = profile.email().trim().toLowerCase(Locale.ROOT);
        UserAccount account = accounts.findByEmail(email)
                .map(existing -> adopt(existing, now))
                .orElseGet(() -> createAccount(email, now));
        identities.save(new FederatedIdentity(key, account.getId(), email, now));
        log.info("Linked a {} identity to account {}", profile.provider().id(), account.getId());
        return account;
    }

    private UserAccount adopt(UserAccount existing, Instant now) {
        requireActive(existing);
        if (existing.getEmailVerifiedAt() == null) {
            existing.setEmailVerifiedAt(now);
            credentials.deleteById(existing.getId());
            tokens.deleteByUserIdAndPurposeAndUsedAtIsNull(existing.getId(), EmailTokenPurpose.VERIFY_EMAIL);
            log.info("Verified account {} through a provider and removed its unverified password", existing.getId());
        }
        return existing;
    }

    private UserAccount createAccount(String email, Instant now) {
        UserAccount account = new UserAccount(email, Set.of(Role.USER));
        account.setEmailVerifiedAt(now);
        return accounts.saveAndFlush(account);
    }

    private static void requireActive(UserAccount account) {
        if (account.getStatus() != AccountStatus.ACTIVE) {
            throw new SocialLoginException(Reason.ACCOUNT_UNAVAILABLE);
        }
    }
}
