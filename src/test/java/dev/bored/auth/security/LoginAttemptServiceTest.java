package dev.bored.auth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

import dev.bored.auth.domain.Role;
import dev.bored.auth.domain.UserAccount;
import dev.bored.auth.repository.UserAccountRepository;
import dev.bored.auth.support.TestAuthProperties;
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
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class LoginAttemptServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-24T10:00:00Z");

    @Mock
    private UserAccountRepository accounts;

    private LoginAttemptService service;
    private UserAccount account;

    @BeforeEach
    void setUp() {
        service = new LoginAttemptService(accounts, TestAuthProperties.create(), Clock.fixed(NOW, ZoneOffset.UTC));
        account = new UserAccount("owner@test.example", Set.of(Role.USER));
        account.setId(UUID.randomUUID());
    }

    @Test
    void aWrongPasswordIsCountedAndTheEmailIsNormalised() {
        when(accounts.findWithLockByEmail("owner@test.example")).thenReturn(Optional.of(account));

        service.recordFailure("  Owner@Test.EXAMPLE ");

        assertThat(account.getFailedLoginCount()).isEqualTo(1);
        assertThat(account.getLockedUntil()).isNull();
    }

    @Test
    void theFifthWrongPasswordLocksTheAccountForFifteenMinutesAndRestartsTheCount() {
        when(accounts.findWithLockByEmail("owner@test.example")).thenReturn(Optional.of(account));

        for (int attempt = 0; attempt < 5; attempt++) {
            service.recordFailure("owner@test.example");
        }

        assertThat(account.getLockedUntil()).isEqualTo(NOW.plus(Duration.ofMinutes(15)));
        assertThat(account.getFailedLoginCount()).isZero();
    }

    @Test
    void anUnknownEmailChangesNothing() {
        when(accounts.findWithLockByEmail("nobody@test.example")).thenReturn(Optional.empty());

        service.recordFailure("nobody@test.example");

        assertThat(account.getFailedLoginCount()).isZero();
    }

    @Test
    void aSuccessfulSignInClearsFailuresAndLockAndStampsTheTime() {
        account.registerFailedLogin(5, NOW);
        account.setLockedUntil(NOW.plusSeconds(60));
        when(accounts.findWithLockById(account.getId())).thenReturn(Optional.of(account));

        service.recordSuccess(account.getId());

        assertThat(account.getFailedLoginCount()).isZero();
        assertThat(account.getLockedUntil()).isNull();
        assertThat(account.getLastLoginAt()).isEqualTo(NOW);
    }

    @Test
    void aSuccessForAnUnknownAccountIsIgnored() {
        UUID unknown = UUID.randomUUID();
        when(accounts.findWithLockById(unknown)).thenReturn(Optional.empty());

        service.recordSuccess(unknown);

        assertThat(account.getLastLoginAt()).isNull();
    }
}
