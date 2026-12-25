package dev.bored.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import dev.bored.auth.domain.AccountStatus;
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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;

@ExtendWith(MockitoExtension.class)
class PasswordResetServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-25T10:00:00Z");
    private static final String PASSWORD = "S3cret-passw0rd!";
    private static final String RAW_TOKEN = "raw-reset-token";
    private static final String INVALID = "This reset link is invalid or has expired";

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
    @Mock
    private SessionRevocationService sessions;
    @Mock
    private PasswordEpochs epochs;

    private PasswordResetService service;

    @BeforeEach
    void setUp() {
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        service = new PasswordResetService(accounts, credentials, tokens, encoder, policy, events, TestAuthProperties.create(),
                clock, new AccountMailLimiter(new SlidingWindowRateLimiter(clock)), sessions, epochs);
    }

    private static UserAccount account(AccountStatus status, Instant verifiedAt) {
        UserAccount account = new UserAccount("owner@test.example", Set.of(Role.USER));
        account.setId(UUID.randomUUID());
        account.setStatus(status);
        account.setEmailVerifiedAt(verifiedAt);
        return account;
    }

    private static EmailToken token(UserAccount account, EmailTokenPurpose purpose, Instant expiresAt) {
        return new EmailToken(account.getId(), purpose, Tokens.sha256Hex(RAW_TOKEN), expiresAt);
    }

    private void whenTheLinkIsOpenedFor(EmailToken token) {
        when(tokens.findWithLockByTokenHash(Tokens.sha256Hex(RAW_TOKEN))).thenReturn(Optional.of(token));
    }

    @Test
    void anActiveAccountGetsAFreshLinkAndEarlierUnusedOnesAreDropped() {
        UserAccount account = account(AccountStatus.ACTIVE, NOW);
        when(accounts.findByEmail("owner@test.example")).thenReturn(Optional.of(account));

        service.requestReset(" Owner@Test.example ");

        verify(tokens).deleteByUserIdAndPurposeAndUsedAtIsNull(account.getId(), EmailTokenPurpose.RESET_PASSWORD);
        ArgumentCaptor<EmailToken> saved = ArgumentCaptor.forClass(EmailToken.class);
        verify(tokens).save(saved.capture());
        ArgumentCaptor<PasswordResetEmailRequested> event = ArgumentCaptor.forClass(PasswordResetEmailRequested.class);
        verify(events).publishEvent(event.capture());
        String link = event.getValue().resetLink();
        assertThat(event.getValue().email()).isEqualTo("owner@test.example");
        assertThat(link).startsWith("https://app.test.example/reset-password?token=");
        String rawToken = link.substring(link.indexOf("token=") + "token=".length());
        assertThat(saved.getValue().getTokenHash()).isEqualTo(Tokens.sha256Hex(rawToken)).isNotEqualTo(rawToken);
        assertThat(saved.getValue().getPurpose()).isEqualTo(EmailTokenPurpose.RESET_PASSWORD);
        assertThat(saved.getValue().getUserId()).isEqualTo(account.getId());
        assertThat(saved.getValue().getExpiresAt()).isEqualTo(NOW.plus(Duration.ofHours(24)));
    }

    @Test
    void anAccountThatNeverVerifiedItsAddressMayAskToo() {
        UserAccount unverified = account(AccountStatus.ACTIVE, null);
        when(accounts.findByEmail("owner@test.example")).thenReturn(Optional.of(unverified));

        service.requestReset("owner@test.example");

        verify(events).publishEvent(any(PasswordResetEmailRequested.class));
    }

    @Test
    void anUnknownAddressGetsNothing() {
        when(accounts.findByEmail("nobody@test.example")).thenReturn(Optional.empty());

        service.requestReset("nobody@test.example");

        verifyNoInteractions(tokens, events);
    }

    @ParameterizedTest
    @EnumSource(value = AccountStatus.class, names = {"DISABLED", "LOCKED"})
    void anAccountThatIsNotActiveGetsNothing(AccountStatus status) {
        when(accounts.findByEmail("owner@test.example")).thenReturn(Optional.of(account(status, NOW)));

        service.requestReset("owner@test.example");

        verifyNoInteractions(tokens, events);
    }

    @Test
    void linksToOneAccountStopAfterTheHourlyLimit() {
        UserAccount account = account(AccountStatus.ACTIVE, NOW);
        when(accounts.findByEmail("owner@test.example")).thenReturn(Optional.of(account));

        for (int attempt = 0; attempt < 5; attempt++) {
            service.requestReset("owner@test.example");
        }

        verify(events, times(3)).publishEvent(any(PasswordResetEmailRequested.class));
    }

    @Test
    void aValidLinkSetsThePasswordClearsTheLockEndsEverySessionAndTellsTheOwner() {
        UserAccount account = account(AccountStatus.ACTIVE, NOW);
        account.setFailedLoginCount(4);
        account.setLockedUntil(NOW.plus(Duration.ofMinutes(10)));
        Credential credential = new Credential(account.getId(), "{enc}old");
        EmailToken token = token(account, EmailTokenPurpose.RESET_PASSWORD, NOW.plusSeconds(60));
        whenTheLinkIsOpenedFor(token);
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));
        when(credentials.findById(account.getId())).thenReturn(Optional.of(credential));
        when(encoder.encode(PASSWORD)).thenReturn("{enc}new");

        service.reset(RAW_TOKEN, PASSWORD);

        verify(policy).check(PASSWORD);
        assertThat(credential.getPasswordHash()).isEqualTo("{enc}new");
        verify(credentials).save(credential);
        assertThat(token.getUsedAt()).isEqualTo(NOW);
        verify(tokens).deleteByUserIdAndPurposeAndUsedAtIsNull(account.getId(), EmailTokenPurpose.RESET_PASSWORD);
        assertThat(account.getFailedLoginCount()).isZero();
        assertThat(account.getLockedUntil()).isNull();
        assertThat(account.getPasswordChangedAt()).isEqualTo(NOW);
        verify(sessions).revokeAllFor(account.getId());
        verify(epochs).evict(account.getId());
        ArgumentCaptor<PasswordChangedEmailRequested> notice = ArgumentCaptor.forClass(PasswordChangedEmailRequested.class);
        verify(events).publishEvent(notice.capture());
        assertThat(notice.getValue().email()).isEqualTo("owner@test.example");
    }

    @Test
    void theLinkAlsoVerifiesAnAddressNobodyHadVerified() {
        UserAccount account = account(AccountStatus.ACTIVE, null);
        whenTheLinkIsOpenedFor(token(account, EmailTokenPurpose.RESET_PASSWORD, NOW.plusSeconds(60)));
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));
        when(credentials.findById(account.getId())).thenReturn(Optional.of(new Credential(account.getId(), "{enc}squatter")));
        when(encoder.encode(PASSWORD)).thenReturn("{enc}new");

        service.reset(RAW_TOKEN, PASSWORD);

        assertThat(account.getEmailVerifiedAt()).isEqualTo(NOW);
    }

    @Test
    void anAccountThatSignsInOnlyWithAProviderGetsItsFirstPassword() {
        UserAccount account = account(AccountStatus.ACTIVE, NOW);
        whenTheLinkIsOpenedFor(token(account, EmailTokenPurpose.RESET_PASSWORD, NOW.plusSeconds(60)));
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));
        when(credentials.findById(account.getId())).thenReturn(Optional.empty());
        when(encoder.encode(PASSWORD)).thenReturn("{enc}first");

        service.reset(RAW_TOKEN, PASSWORD);

        ArgumentCaptor<Credential> saved = ArgumentCaptor.forClass(Credential.class);
        verify(credentials).save(saved.capture());
        assertThat(saved.getValue().getUserId()).isEqualTo(account.getId());
        assertThat(saved.getValue().getPasswordHash()).isEqualTo("{enc}first");
    }

    @Test
    void anUnknownLinkIsRefusedBeforeAnythingIsCheckedOrHashed() {
        when(tokens.findWithLockByTokenHash(anyString())).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.reset("made-up", PASSWORD)).isInstanceOfSatisfying(GenericException.class, e -> {
            assertThat(e.getMessage()).isEqualTo(INVALID);
            assertThat(e.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST);
        });

        verifyNoInteractions(policy, encoder, sessions, events, credentials);
    }

    @Test
    void aVerificationLinkCannotResetAPassword() {
        UserAccount account = account(AccountStatus.ACTIVE, NOW);
        whenTheLinkIsOpenedFor(token(account, EmailTokenPurpose.VERIFY_EMAIL, NOW.plusSeconds(60)));

        assertThatThrownBy(() -> service.reset(RAW_TOKEN, PASSWORD)).hasMessage(INVALID);

        verifyNoInteractions(policy, encoder, sessions, events, credentials);
    }

    @Test
    void aUsedLinkIsRefused() {
        UserAccount account = account(AccountStatus.ACTIVE, NOW);
        EmailToken used = token(account, EmailTokenPurpose.RESET_PASSWORD, NOW.plusSeconds(60));
        used.setUsedAt(NOW.minusSeconds(5));
        whenTheLinkIsOpenedFor(used);

        assertThatThrownBy(() -> service.reset(RAW_TOKEN, PASSWORD)).hasMessage(INVALID);

        verifyNoInteractions(policy, encoder, sessions, events, credentials);
    }

    @Test
    void anExpiredLinkIsRefused() {
        UserAccount account = account(AccountStatus.ACTIVE, NOW);
        whenTheLinkIsOpenedFor(token(account, EmailTokenPurpose.RESET_PASSWORD, NOW));

        assertThatThrownBy(() -> service.reset(RAW_TOKEN, PASSWORD)).hasMessage(INVALID);

        verifyNoInteractions(policy, encoder, sessions, events, credentials);
    }

    @ParameterizedTest
    @EnumSource(value = AccountStatus.class, names = {"DISABLED", "LOCKED"})
    void aLinkForAnAccountThatIsNotActiveIsRefusedLikeAnyOtherBadLink(AccountStatus status) {
        UserAccount account = account(status, NOW);
        whenTheLinkIsOpenedFor(token(account, EmailTokenPurpose.RESET_PASSWORD, NOW.plusSeconds(60)));
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));

        assertThatThrownBy(() -> service.reset(RAW_TOKEN, PASSWORD)).hasMessage(INVALID);

        verifyNoInteractions(policy, encoder, sessions, events, credentials);
    }

    @Test
    void aLinkWhoseAccountIsGoneIsRefused() {
        UserAccount account = account(AccountStatus.ACTIVE, NOW);
        whenTheLinkIsOpenedFor(token(account, EmailTokenPurpose.RESET_PASSWORD, NOW.plusSeconds(60)));
        when(accounts.findById(account.getId())).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.reset(RAW_TOKEN, PASSWORD)).hasMessage(INVALID);

        verifyNoInteractions(policy, encoder, sessions, events, credentials);
    }

    @Test
    void aPasswordTheRulesRefuseChangesNothingAndLeavesTheLinkUsable() {
        UserAccount account = account(AccountStatus.ACTIVE, NOW);
        EmailToken token = token(account, EmailTokenPurpose.RESET_PASSWORD, NOW.plusSeconds(60));
        whenTheLinkIsOpenedFor(token);
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));
        doThrow(new GenericException("Choose a longer password", HttpStatus.BAD_REQUEST)).when(policy).check("short");

        assertThatThrownBy(() -> service.reset(RAW_TOKEN, "short")).hasMessage("Choose a longer password");

        assertThat(token.getUsedAt()).isNull();
        assertThat(account.getPasswordChangedAt()).isNull();
        verify(credentials, never()).save(any());
        verifyNoInteractions(encoder, sessions, events);
    }
}
