package dev.bored.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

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
import dev.bored.auth.support.TestAuthProperties;
import dev.bored.common.exception.GenericException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@ExtendWith(MockitoExtension.class)
class RegistrationServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-24T10:00:00Z");
    private static final String PASSWORD = "S3cret-passw0rd!";

    @Mock
    private UserAccountRepository accounts;
    @Mock
    private CredentialRepository credentials;
    @Mock
    private EmailTokenRepository tokens;
    @Mock
    private PasswordEncoder encoder;
    @Mock
    private PasswordPolicy policy;
    @Mock
    private ApplicationEventPublisher events;

    private RegistrationService service;

    @BeforeEach
    void setUp() {
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        service = new RegistrationService(accounts, credentials, tokens, encoder, policy, events, TestAuthProperties.create(),
                clock, new TransactionTemplate(mock(PlatformTransactionManager.class)),
                new AccountMailLimiter(new SlidingWindowRateLimiter(clock)));
    }

    private UserAccount saved(String email) {
        UserAccount account = new UserAccount(email, Set.of(Role.USER));
        account.setId(UUID.randomUUID());
        return account;
    }

    @Test
    void registersAnAccountWithTheUserRoleAHashedPasswordAndAVerificationEmail() {
        when(encoder.encode(PASSWORD)).thenReturn("{enc}hash");
        when(accounts.findByEmail("owner@test.example")).thenReturn(Optional.empty());
        when(accounts.saveAndFlush(any(UserAccount.class))).thenAnswer(call -> {
            UserAccount account = call.getArgument(0);
            account.setId(UUID.randomUUID());
            return account;
        });

        service.register("  Owner@Test.EXAMPLE ", PASSWORD);

        ArgumentCaptor<UserAccount> account = ArgumentCaptor.forClass(UserAccount.class);
        verify(accounts).saveAndFlush(account.capture());
        assertThat(account.getValue().getEmail()).isEqualTo("owner@test.example");
        assertThat(account.getValue().getRoles()).containsExactly(Role.USER);
        assertThat(account.getValue().getEmailVerifiedAt()).isNull();

        ArgumentCaptor<Credential> credential = ArgumentCaptor.forClass(Credential.class);
        verify(credentials).save(credential.capture());
        assertThat(credential.getValue().getPasswordHash()).isEqualTo("{enc}hash");

        ArgumentCaptor<EmailToken> token = ArgumentCaptor.forClass(EmailToken.class);
        verify(tokens).save(token.capture());
        ArgumentCaptor<VerificationEmailRequested> event = ArgumentCaptor.forClass(VerificationEmailRequested.class);
        verify(events).publishEvent(event.capture());
        String link = event.getValue().verificationLink();
        assertThat(event.getValue().email()).isEqualTo("owner@test.example");
        assertThat(link).startsWith("https://app.test.example/verify-email?token=");
        String rawToken = link.substring(link.indexOf("token=") + 6);
        assertThat(token.getValue().getTokenHash()).isEqualTo(Tokens.sha256Hex(rawToken)).isNotEqualTo(rawToken);
        assertThat(token.getValue().getPurpose()).isEqualTo(EmailTokenPurpose.VERIFY_EMAIL);
        assertThat(token.getValue().getExpiresAt()).isEqualTo(NOW.plus(Duration.ofHours(24)));
    }

    @Test
    void aVerifiedAddressDoesTheSameWorkButChangesAndSendsNothing() {
        UserAccount verified = saved("owner@test.example");
        verified.setEmailVerifiedAt(NOW);
        when(encoder.encode(PASSWORD)).thenReturn("{enc}hash");
        when(accounts.findByEmail("owner@test.example")).thenReturn(Optional.of(verified));

        service.register("owner@test.example", PASSWORD);

        verify(policy).check(PASSWORD);
        verify(encoder).encode(PASSWORD);
        verify(accounts, never()).saveAndFlush(any());
        verifyNoInteractions(credentials, tokens, events);
    }

    @Test
    void registeringAnUnverifiedAddressReplacesTheEarlierPasswordAndSendsAFreshLink() {
        UserAccount unverified = saved("owner@test.example");
        Credential attackerCredential = new Credential(unverified.getId(), "{enc}attacker");
        when(encoder.encode(PASSWORD)).thenReturn("{enc}owner");
        when(accounts.findByEmail("owner@test.example")).thenReturn(Optional.of(unverified));
        when(credentials.findById(unverified.getId())).thenReturn(Optional.of(attackerCredential));

        service.register("owner@test.example", PASSWORD);

        assertThat(attackerCredential.getPasswordHash()).isEqualTo("{enc}owner");
        verify(credentials).save(attackerCredential);
        verify(tokens).deleteByUserIdAndPurposeAndUsedAtIsNull(unverified.getId(), EmailTokenPurpose.VERIFY_EMAIL);
        verify(tokens).save(any(EmailToken.class));
        verify(events).publishEvent(any(VerificationEmailRequested.class));
        verify(accounts, never()).saveAndFlush(any());
    }

    @Test
    void aRejectedPasswordStopsBeforeAnyHashingOrStorage() {
        doThrow(new GenericException("weak", HttpStatus.BAD_REQUEST)).when(policy).check("weak");

        assertThatThrownBy(() -> service.register("owner@test.example", "weak")).isInstanceOf(GenericException.class);

        verifyNoInteractions(encoder, accounts, credentials, tokens, events);
    }

    @Test
    void aConcurrentDuplicateIsSwallowedLikeAnyOtherDuplicate() {
        when(encoder.encode(PASSWORD)).thenReturn("{enc}hash");
        when(accounts.findByEmail("owner@test.example")).thenReturn(Optional.empty());
        when(accounts.saveAndFlush(any(UserAccount.class))).thenThrow(new DataIntegrityViolationException("duplicate"));

        assertThatCode(() -> service.register("owner@test.example", PASSWORD)).doesNotThrowAnyException();

        verifyNoInteractions(events);
    }

    private EmailToken tokenFor(UserAccount account, EmailTokenPurpose purpose, Instant expiresAt, Instant usedAt) {
        EmailToken token = new EmailToken(account.getId(), purpose, Tokens.sha256Hex("raw-token"), expiresAt);
        token.setUsedAt(usedAt);
        return token;
    }

    @Test
    void verifyingMarksTheTokenUsedAndTheAddressVerified() {
        UserAccount account = saved("owner@test.example");
        EmailToken token = tokenFor(account, EmailTokenPurpose.VERIFY_EMAIL, NOW.plusSeconds(60), null);
        when(tokens.findByTokenHash(Tokens.sha256Hex("raw-token"))).thenReturn(Optional.of(token));
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));

        service.verifyEmail("raw-token");

        assertThat(token.getUsedAt()).isEqualTo(NOW);
        assertThat(account.getEmailVerifiedAt()).isEqualTo(NOW);
    }

    @Test
    void verifyingKeepsTheOriginalTimestampOfAnAlreadyVerifiedAddress() {
        UserAccount account = saved("owner@test.example");
        Instant earlier = NOW.minusSeconds(3600);
        account.setEmailVerifiedAt(earlier);
        EmailToken token = tokenFor(account, EmailTokenPurpose.VERIFY_EMAIL, NOW.plusSeconds(60), null);
        when(tokens.findByTokenHash(Tokens.sha256Hex("raw-token"))).thenReturn(Optional.of(token));
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));

        service.verifyEmail("raw-token");

        assertThat(account.getEmailVerifiedAt()).isEqualTo(earlier);
    }

    @Test
    void unknownExpiredUsedAndWrongPurposeTokensAreAllRejectedTheSameWay() {
        UserAccount account = saved("owner@test.example");
        when(tokens.findByTokenHash(Tokens.sha256Hex("unknown"))).thenReturn(Optional.empty());
        when(tokens.findByTokenHash(Tokens.sha256Hex("raw-token")))
                .thenReturn(Optional.of(tokenFor(account, EmailTokenPurpose.VERIFY_EMAIL, NOW.minusSeconds(1), null)))
                .thenReturn(Optional.of(tokenFor(account, EmailTokenPurpose.VERIFY_EMAIL, NOW.plusSeconds(60), NOW.minusSeconds(5))))
                .thenReturn(Optional.of(tokenFor(account, EmailTokenPurpose.RESET_PASSWORD, NOW.plusSeconds(60), null)));

        for (String raw : new String[] {"unknown", "raw-token", "raw-token", "raw-token"}) {
            assertThatThrownBy(() -> service.verifyEmail(raw)).isInstanceOfSatisfying(GenericException.class, error -> {
                assertThat(error.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST);
                assertThat(error.getMessage()).isEqualTo("This verification link is invalid or has expired");
            });
        }
    }

    @Test
    void resendIssuesAFreshLinkAndRevokesTheOldOneForAnUnverifiedAccount() {
        UserAccount account = saved("owner@test.example");
        when(accounts.findByEmail("owner@test.example")).thenReturn(Optional.of(account));

        service.resendVerification(" Owner@test.example ");

        verify(tokens).deleteByUserIdAndPurposeAndUsedAtIsNull(account.getId(), EmailTokenPurpose.VERIFY_EMAIL);
        verify(tokens).save(any(EmailToken.class));
        verify(events).publishEvent(any(VerificationEmailRequested.class));
    }

    @Test
    void followUpEmailsToOneAccountStopAfterTheHourlyLimitWithoutRevokingTheCurrentLink() {
        UserAccount account = saved("owner@test.example");
        when(accounts.findByEmail("owner@test.example")).thenReturn(Optional.of(account));

        for (int attempt = 0; attempt < 5; attempt++) {
            service.resendVerification("owner@test.example");
        }

        verify(events, times(3)).publishEvent(any(VerificationEmailRequested.class));
        verify(tokens, times(3)).deleteByUserIdAndPurposeAndUsedAtIsNull(account.getId(), EmailTokenPurpose.VERIFY_EMAIL);
    }

    @Test
    void reRegisteringAnUnverifiedAddressSharesTheSameEmailLimit() {
        UserAccount unverified = saved("owner@test.example");
        when(encoder.encode(PASSWORD)).thenReturn("{enc}new");
        when(accounts.findByEmail("owner@test.example")).thenReturn(Optional.of(unverified));
        for (int attempt = 0; attempt < 3; attempt++) {
            service.resendVerification("owner@test.example");
        }

        service.register("owner@test.example", PASSWORD);

        verifyNoInteractions(credentials);
        verify(events, times(3)).publishEvent(any(VerificationEmailRequested.class));
    }

    @Test
    void resendDoesNothingForVerifiedOrUnknownAddresses() {
        UserAccount verified = saved("owner@test.example");
        verified.setEmailVerifiedAt(NOW);
        when(accounts.findByEmail("owner@test.example")).thenReturn(Optional.of(verified));
        when(accounts.findByEmail("nobody@test.example")).thenReturn(Optional.empty());

        service.resendVerification("owner@test.example");
        service.resendVerification("nobody@test.example");

        verifyNoInteractions(tokens, events);
    }
}
