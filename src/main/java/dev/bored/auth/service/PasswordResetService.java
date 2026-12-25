package dev.bored.auth.service;

import dev.bored.auth.config.AuthProperties;
import dev.bored.auth.domain.AccountStatus;
import dev.bored.auth.domain.Credential;
import dev.bored.auth.domain.EmailToken;
import dev.bored.auth.domain.EmailTokenPurpose;
import dev.bored.auth.domain.UserAccount;
import dev.bored.auth.repository.CredentialRepository;
import dev.bored.auth.repository.EmailTokenRepository;
import dev.bored.auth.repository.UserAccountRepository;
import dev.bored.auth.security.Tokens;
import dev.bored.common.exception.GenericException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.time.Clock;
import java.time.Instant;
import java.util.Locale;
import java.util.UUID;

/**
 * Forgotten passwords: a one-time link by email, then a new password.
 * <p>
 * Asking for a link never reveals whether an address has an account: the answer is the same, and the email goes out
 * after the commit. Only the SHA-256 of the link's token is stored, a link works once, and asking again replaces any
 * link that was still unused. An account that never verified its address can reset too: the link proves the mailbox, so
 * it also verifies the address and replaces whatever password a squatter may have set. An account that signs in only with
 * Google or GitHub gets its first password this way.
 * </p>
 * <p>
 * A reset ends every session: the token sessions are revoked, and the sign-in sessions on the auth server stop being
 * trusted (see {@code PasswordChangedFilter}). The owner of the address is told by email.
 * </p>
 *
 * @author Bored Software Developer
 * @since 2026-12-25
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class PasswordResetService {

    private final UserAccountRepository accounts;
    private final CredentialRepository credentials;
    private final EmailTokenRepository tokens;
    private final PasswordEncoder passwordEncoder;
    private final PasswordPolicy passwordPolicy;
    private final ApplicationEventPublisher events;
    private final AuthProperties properties;
    private final Clock clock;
    private final AccountMailLimiter mailLimiter;
    private final SessionRevocationService sessions;
    private final PasswordEpochs epochs;

    /** Sends a link to an active account; silent for unknown, disabled or over-limit addresses. */
    @Transactional
    public void requestReset(String rawEmail) {
        accounts.findByEmail(normalize(rawEmail))
                .filter(account -> account.getStatus() == AccountStatus.ACTIVE)
                .filter(account -> mailLimiter.tryAcquire("reset", account.getId(), properties.accounts().resetEmailsPerHour()))
                .ifPresent(this::issueLink);
    }

    /**
     * Sets the new password for the link's account.
     *
     * @throws GenericException 400 when the link is unknown, used, expired or its account is not active, or when the
     *                          password is refused by the policy (the link then stays usable)
     */
    @Transactional
    public void reset(String rawToken, String newPassword) {
        Instant now = clock.instant();
        EmailToken token = tokens.findWithLockByTokenHash(Tokens.sha256Hex(rawToken))
                .filter(found -> found.getPurpose() == EmailTokenPurpose.RESET_PASSWORD)
                .filter(found -> found.getUsedAt() == null && found.getExpiresAt().isAfter(now))
                .orElseThrow(PasswordResetService::invalidLink);
        UserAccount account = accounts.findById(token.getUserId())
                .filter(found -> found.getStatus() == AccountStatus.ACTIVE)
                .orElseThrow(PasswordResetService::invalidLink);
        passwordPolicy.check(newPassword);
        String passwordHash = passwordEncoder.encode(newPassword);

        token.setUsedAt(now);
        tokens.deleteByUserIdAndPurposeAndUsedAtIsNull(account.getId(), EmailTokenPurpose.RESET_PASSWORD);
        Credential credential = credentials.findById(account.getId()).orElseGet(() -> new Credential(account.getId(), passwordHash));
        credential.setPasswordHash(passwordHash);
        credentials.save(credential);
        if (account.getEmailVerifiedAt() == null) {
            account.setEmailVerifiedAt(now);
        }
        account.registerPasswordReset(now);
        sessions.revokeAllFor(account.getId());
        evictAfterCommit(account.getId());
        events.publishEvent(new PasswordChangedEmailRequested(account.getEmail()));
        log.info("Password reset completed for account {}", account.getId());
    }

    private void issueLink(UserAccount account) {
        tokens.deleteByUserIdAndPurposeAndUsedAtIsNull(account.getId(), EmailTokenPurpose.RESET_PASSWORD);
        String rawToken = Tokens.newToken();
        tokens.save(new EmailToken(account.getId(), EmailTokenPurpose.RESET_PASSWORD, Tokens.sha256Hex(rawToken),
                clock.instant().plus(properties.accounts().resetTtl())));
        events.publishEvent(new PasswordResetEmailRequested(account.getEmail(),
                properties.frontendUrl() + "/reset-password?token=" + rawToken));
        log.info("Password reset link issued for account {}", account.getId());
    }

    /** After the commit, so a request in the gap cannot load the old value again and keep it for the cache lifetime. */
    private void evictAfterCommit(UUID accountId) {
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    epochs.evict(accountId);
                }
            });
        } else {
            epochs.evict(accountId);
        }
    }

    private static GenericException invalidLink() {
        return new GenericException("This reset link is invalid or has expired", HttpStatus.BAD_REQUEST);
    }

    private static String normalize(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }
}
