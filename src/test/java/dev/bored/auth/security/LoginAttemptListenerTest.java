package dev.bored.auth.security;

import dev.bored.auth.config.AuthProperties;
import dev.bored.auth.repository.UserAccountRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.userdetails.User;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;

import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

@ExtendWith(MockitoExtension.class)
class LoginAttemptListenerTest {

    private static final Instant NOW = Instant.parse("2026-12-24T10:00:00Z");

    @Mock
    private UserAccountRepository accounts;

    private LoginAttemptListener listener;

    @BeforeEach
    void setUp() {
        AuthProperties properties = new AuthProperties("https://auth.test.example", "https://app.test.example",
                "https://api.test.example", "", new AuthProperties.Client("bored-web", "s"),
                new AuthProperties.Keys("pem", null), new AuthProperties.Accounts(5, Duration.ofMinutes(15), Duration.ofHours(24)));
        listener = new LoginAttemptListener(accounts, properties, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @Test
    void wrongPasswordCountsAgainstTheNormalisedEmailWithTheConfiguredLockout() {
        listener.onBadCredentials(new AuthenticationFailureBadCredentialsEvent(
                new UsernamePasswordAuthenticationToken("  Owner@Test.EXAMPLE ", "x"), new BadCredentialsException("bad")));

        verify(accounts).recordFailedLogin("owner@test.example", 5, NOW.plus(Duration.ofMinutes(15)));
    }

    @Test
    void blankUsernamesAreIgnored() {
        listener.onBadCredentials(new AuthenticationFailureBadCredentialsEvent(
                new UsernamePasswordAuthenticationToken(" ", "x"), new BadCredentialsException("bad")));

        verifyNoInteractions(accounts);
    }

    @Test
    void successfulSignInClearsTheCounterAndStampsTheTime() {
        UUID id = UUID.randomUUID();
        User principal = new User(id.toString(), "pw", List.of());

        listener.onSuccess(new AuthenticationSuccessEvent(new UsernamePasswordAuthenticationToken(principal, "pw", List.of())));

        verify(accounts).recordSuccessfulLogin(id, NOW);
    }

    @Test
    void successesOfOtherAuthenticationTypesAreIgnored() {
        listener.onSuccess(new AuthenticationSuccessEvent(new UsernamePasswordAuthenticationToken("bored-web", "secret", List.of())));

        verifyNoInteractions(accounts);
    }
}
