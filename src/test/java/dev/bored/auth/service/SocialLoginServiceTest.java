package dev.bored.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import dev.bored.auth.domain.AccountStatus;
import dev.bored.auth.domain.EmailTokenPurpose;
import dev.bored.auth.domain.FederatedIdentity;
import dev.bored.auth.domain.FederatedIdentityId;
import dev.bored.auth.domain.Role;
import dev.bored.auth.domain.SocialProvider;
import dev.bored.auth.domain.UserAccount;
import dev.bored.auth.repository.CredentialRepository;
import dev.bored.auth.repository.EmailTokenRepository;
import dev.bored.auth.repository.FederatedIdentityRepository;
import dev.bored.auth.repository.UserAccountRepository;
import dev.bored.auth.service.SocialLoginException.Reason;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@ExtendWith(MockitoExtension.class)
class SocialLoginServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-25T10:00:00Z");
    private static final FederatedIdentityId KEY = new FederatedIdentityId("google", "sub-1");

    @Mock
    private UserAccountRepository accounts;
    @Mock
    private CredentialRepository credentials;
    @Mock
    private FederatedIdentityRepository identities;
    @Mock
    private EmailTokenRepository tokens;
    @Mock
    private PasswordEpochs epochs;

    private SocialLoginService service;

    @BeforeEach
    void setUp() {
        service = new SocialLoginService(accounts, credentials, identities, tokens, Clock.fixed(NOW, ZoneOffset.UTC),
                new TransactionTemplate(mock(PlatformTransactionManager.class)), epochs);
    }

    private static SocialProfile google(String email, boolean verified) {
        return new SocialProfile(SocialProvider.GOOGLE, "sub-1", email, verified);
    }

    private static UserAccount account(String email, Instant verifiedAt, AccountStatus status) {
        UserAccount account = new UserAccount(email, Set.of(Role.USER));
        account.setId(UUID.randomUUID());
        account.setEmailVerifiedAt(verifiedAt);
        account.setStatus(status);
        return account;
    }

    private static FederatedIdentity linkedTo(UserAccount account) {
        return new FederatedIdentity(KEY, account.getId(), account.getEmail(), NOW);
    }

    @Test
    void aLinkedIdentitySignsInAsItsAccountAndRecordsTheLogin() {
        UserAccount account = account("a@test.example", NOW, AccountStatus.ACTIVE);
        account.registerPasswordReset(NOW.minusSeconds(60));
        when(identities.findById(KEY)).thenReturn(Optional.of(linkedTo(account)));
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));

        UserAccount result = service.signIn(google("changed@test.example", true));

        assertThat(result).isSameAs(account);
        assertThat(account.getLastLoginAt()).isEqualTo(NOW);
        verify(identities, never()).save(any());
        verify(accounts, never()).findByEmail(any());
        // The sign-in is checked against the last password reset, which was read together with the account.
        verify(epochs).remember(account.getId(), NOW.minusSeconds(60));
    }

    @ParameterizedTest
    @EnumSource(value = AccountStatus.class, names = {"DISABLED", "LOCKED"})
    void aLinkedIdentityOfAnAccountThatIsNotActiveIsRefused(AccountStatus status) {
        UserAccount account = account("a@test.example", NOW, status);
        when(identities.findById(KEY)).thenReturn(Optional.of(linkedTo(account)));
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));

        assertThatThrownBy(() -> service.signIn(google("a@test.example", true)))
                .isInstanceOf(SocialLoginException.class).extracting("reason").isEqualTo(Reason.ACCOUNT_UNAVAILABLE);
        assertThat(account.getLastLoginAt()).isNull();
    }

    @Test
    void aLinkedIdentityWhoseAccountNoLongerExistsIsRefused() {
        UUID gone = UUID.randomUUID();
        when(identities.findById(KEY)).thenReturn(Optional.of(new FederatedIdentity(KEY, gone, "a@test.example", NOW)));
        when(accounts.findById(gone)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.signIn(google("a@test.example", true)))
                .isInstanceOf(SocialLoginException.class).extracting("reason").isEqualTo(Reason.ACCOUNT_UNAVAILABLE);
    }

    @ParameterizedTest
    @CsvSource(value = {"a@test.example,false", "NULL,true", "'   ',true"}, nullValues = "NULL")
    void aFirstSignInWithoutAVerifiedEmailIsRefusedAndNothingIsStored(String email, boolean verified) {
        when(identities.findById(KEY)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.signIn(google(email, verified)))
                .isInstanceOf(SocialLoginException.class).extracting("reason").isEqualTo(Reason.EMAIL_NOT_VERIFIED);

        verify(accounts, never()).findByEmail(any());
        verify(accounts, never()).saveAndFlush(any());
        verify(identities, never()).save(any());
    }

    @Test
    void aFirstSignInWithAnUnknownAddressCreatesAVerifiedUserAccountWithNoPassword() {
        when(identities.findById(KEY)).thenReturn(Optional.empty());
        when(accounts.findByEmail("new@test.example")).thenReturn(Optional.empty());
        when(accounts.saveAndFlush(any(UserAccount.class))).thenAnswer(invocation -> {
            UserAccount created = invocation.getArgument(0);
            created.setId(UUID.randomUUID());
            return created;
        });

        UserAccount result = service.signIn(google("  New@Test.Example ", true));

        assertThat(result.getEmail()).isEqualTo("new@test.example");
        assertThat(result.getRoles()).containsExactly(Role.USER);
        assertThat(result.getEmailVerifiedAt()).isEqualTo(NOW);
        assertThat(result.getLastLoginAt()).isEqualTo(NOW);
        ArgumentCaptor<FederatedIdentity> linked = ArgumentCaptor.forClass(FederatedIdentity.class);
        verify(identities).save(linked.capture());
        assertThat(linked.getValue().getId()).isEqualTo(KEY);
        assertThat(linked.getValue().getUserId()).isEqualTo(result.getId());
        assertThat(linked.getValue().getEmail()).isEqualTo("new@test.example");
        verifyNoInteractions(credentials, tokens);
    }

    @Test
    void aVerifiedAccountWithTheSameAddressGetsTheIdentityLinkedAndKeepsItsPassword() {
        Instant verifiedBefore = NOW.minusSeconds(86_400);
        UserAccount existing = account("a@test.example", verifiedBefore, AccountStatus.ACTIVE);
        when(identities.findById(KEY)).thenReturn(Optional.empty());
        when(accounts.findByEmail("a@test.example")).thenReturn(Optional.of(existing));

        UserAccount result = service.signIn(google("A@Test.example", true));

        assertThat(result).isSameAs(existing);
        assertThat(existing.getEmailVerifiedAt()).isEqualTo(verifiedBefore);
        verify(identities).save(any(FederatedIdentity.class));
        verify(accounts, never()).saveAndFlush(any());
        verifyNoInteractions(credentials, tokens);
    }

    @Test
    void anUnverifiedAccountBecomesVerifiedAndLosesItsPasswordSoAPreRegistrationCannotSurvive() {
        UserAccount existing = account("a@test.example", null, AccountStatus.ACTIVE);
        when(identities.findById(KEY)).thenReturn(Optional.empty());
        when(accounts.findByEmail("a@test.example")).thenReturn(Optional.of(existing));

        UserAccount result = service.signIn(google("a@test.example", true));

        assertThat(result).isSameAs(existing);
        assertThat(existing.getEmailVerifiedAt()).isEqualTo(NOW);
        verify(credentials).deleteById(existing.getId());
        verify(tokens).deleteByUserIdAndPurposeAndUsedAtIsNull(existing.getId(), EmailTokenPurpose.VERIFY_EMAIL);
        verify(identities).save(any(FederatedIdentity.class));
    }

    @ParameterizedTest
    @EnumSource(value = AccountStatus.class, names = {"DISABLED", "LOCKED"})
    void anAccountThatIsNotActiveIsNeverLinkedByAddress(AccountStatus status) {
        UserAccount existing = account("a@test.example", NOW, status);
        when(identities.findById(KEY)).thenReturn(Optional.empty());
        when(accounts.findByEmail("a@test.example")).thenReturn(Optional.of(existing));

        assertThatThrownBy(() -> service.signIn(google("a@test.example", true)))
                .isInstanceOf(SocialLoginException.class).extracting("reason").isEqualTo(Reason.ACCOUNT_UNAVAILABLE);

        verify(identities, never()).save(any());
        verifyNoInteractions(credentials, tokens);
    }

    @Test
    void aFirstSignInThatLosesARaceIsResolvedAgainAgainstTheRowsTheWinnerCreated() {
        UserAccount winner = account("new@test.example", NOW, AccountStatus.ACTIVE);
        when(identities.findById(KEY)).thenReturn(Optional.empty(), Optional.of(linkedTo(winner)));
        when(accounts.findByEmail("new@test.example")).thenReturn(Optional.empty());
        when(accounts.saveAndFlush(any(UserAccount.class))).thenThrow(new DataIntegrityViolationException("duplicate email"));
        when(accounts.findById(winner.getId())).thenReturn(Optional.of(winner));

        UserAccount result = service.signIn(google("new@test.example", true));

        assertThat(result).isSameAs(winner);
        verify(accounts, times(1)).saveAndFlush(any());
    }
}
