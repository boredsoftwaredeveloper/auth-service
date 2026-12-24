package dev.bored.auth.service;

import dev.bored.auth.config.AuthProperties;
import dev.bored.auth.domain.Credential;
import dev.bored.auth.domain.EmailToken;
import dev.bored.auth.domain.EmailTokenPurpose;
import dev.bored.auth.domain.Role;
import dev.bored.auth.domain.UserAccount;
import dev.bored.auth.repository.CredentialRepository;
import dev.bored.auth.repository.EmailTokenRepository;
import dev.bored.auth.repository.UserAccountRepository;
import dev.bored.auth.security.SlidingWindowRateLimiter;
import dev.bored.auth.security.Tokens;
import dev.bored.common.exception.GenericException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * Sign-up and email verification.
 * <p>
 * Registration never reveals whether an address is already taken: a duplicate does the same work (policy check and
 * password hash) and returns normally. The verification email is sent asynchronously after the commit, so mail
 * latency cannot tell a new address from a taken one. Accounts cannot sign in until the address is verified.
 * </p>
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class RegistrationService {

    private final UserAccountRepository accounts;
    private final CredentialRepository credentials;
    private final EmailTokenRepository tokens;
    private final PasswordEncoder passwordEncoder;
    private final PasswordPolicy passwordPolicy;
    private final ApplicationEventPublisher events;
    private final AuthProperties properties;
    private final Clock clock;
    private final TransactionTemplate transactions;
    private final SlidingWindowRateLimiter rateLimiter;

    public void register(String rawEmail, String password) {
        String email = normalize(rawEmail);
        passwordPolicy.check(password);
        // Hash before looking the address up, so a taken address costs the same time as a new one.
        String passwordHash = passwordEncoder.encode(password);
        try {
            transactions.executeWithoutResult(status -> create(email, passwordHash));
        } catch (DataIntegrityViolationException e) {
            log.debug("Concurrent registration for the same address ignored");
        }
    }

    @Transactional
    public void verifyEmail(String rawToken) {
        Instant now = clock.instant();
        EmailToken token = tokens.findByTokenHash(Tokens.sha256Hex(rawToken))
                .filter(found -> found.getPurpose() == EmailTokenPurpose.VERIFY_EMAIL)
                .filter(found -> found.getUsedAt() == null && found.getExpiresAt().isAfter(now))
                .orElseThrow(() -> new GenericException("This verification link is invalid or has expired", HttpStatus.BAD_REQUEST));
        token.setUsedAt(now);
        accounts.findById(token.getUserId()).ifPresent(account -> {
            if (account.getEmailVerifiedAt() == null) {
                account.setEmailVerifiedAt(now);
            }
        });
    }

    /** Sends a fresh link to an unverified account; silent for unknown, verified or over-limit addresses. */
    @Transactional
    public void resendVerification(String rawEmail) {
        accounts.findByEmail(normalize(rawEmail))
                .filter(account -> account.getEmailVerifiedAt() == null)
                .filter(this::mayEmail)
                .ifPresent(account -> {
                    tokens.deleteByUserIdAndPurposeAndUsedAtIsNull(account.getId(), EmailTokenPurpose.VERIFY_EMAIL);
                    issueVerification(account);
                });
    }

    private void create(String email, String passwordHash) {
        Optional<UserAccount> existing = accounts.findByEmail(email);
        if (existing.isPresent()) {
            restartUnverified(existing.get(), passwordHash);
            return;
        }
        UserAccount account = accounts.saveAndFlush(new UserAccount(email, Set.of(Role.USER)));
        credentials.save(new Credential(account.getId(), passwordHash));
        issueVerification(account);
    }

    /**
     * Someone registering an address that is still unverified replaces the earlier password and gets a fresh link.
     * Without this, anyone could pre-register another person's address with a password only they know, and keep
     * that account once the real owner verified it. A verified account is left untouched.
     */
    private void restartUnverified(UserAccount account, String passwordHash) {
        if (account.getEmailVerifiedAt() != null || !mayEmail(account)) {
            return;
        }
        credentials.findById(account.getId()).ifPresent(credential -> {
            credential.setPasswordHash(passwordHash);
            credentials.save(credential);
        });
        tokens.deleteByUserIdAndPurposeAndUsedAtIsNull(account.getId(), EmailTokenPurpose.VERIFY_EMAIL);
        issueVerification(account);
    }

    /**
     * Caps the follow-up emails (resends and re-registrations; the first email after sign-up is not counted) one
     * account can be sent per hour, so nobody can mail-bomb an address or burn the daily Brevo quota. Counted per
     * instance, and keyed by account id so no address is held in memory.
     */
    private boolean mayEmail(UserAccount account) {
        boolean allowed = rateLimiter.tryAcquire("verification-mail:" + account.getId(),
                properties.accounts().verificationEmailsPerHour(), Duration.ofHours(1)).allowed();
        if (!allowed) {
            log.warn("Verification email limit reached for account {}", account.getId());
        }
        return allowed;
    }

    private void issueVerification(UserAccount account) {
        String rawToken = Tokens.newToken();
        tokens.save(new EmailToken(account.getId(), EmailTokenPurpose.VERIFY_EMAIL, Tokens.sha256Hex(rawToken),
                clock.instant().plus(properties.accounts().verificationTtl())));
        events.publishEvent(new VerificationEmailRequested(account.getEmail(),
                properties.frontendUrl() + "/verify-email?token=" + rawToken));
    }

    private static String normalize(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }
}
