package dev.bored.auth.security;

import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

import java.util.List;
import java.util.UUID;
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

@ExtendWith(MockitoExtension.class)
class LoginAttemptListenerTest {

    @Mock
    private LoginAttemptService loginAttempts;

    private LoginAttemptListener listener;

    @BeforeEach
    void setUp() {
        listener = new LoginAttemptListener(loginAttempts);
    }

    @Test
    void wrongPasswordIsCountedAgainstTheTypedEmail() {
        listener.onBadCredentials(new AuthenticationFailureBadCredentialsEvent(
                new UsernamePasswordAuthenticationToken("Owner@Test.EXAMPLE", "x"), new BadCredentialsException("bad")));

        verify(loginAttempts).recordFailure("Owner@Test.EXAMPLE");
    }

    @Test
    void blankUsernamesAreIgnored() {
        listener.onBadCredentials(new AuthenticationFailureBadCredentialsEvent(
                new UsernamePasswordAuthenticationToken(" ", "x"), new BadCredentialsException("bad")));

        verifyNoInteractions(loginAttempts);
    }

    @Test
    void successfulSignInIsReportedForTheAccountId() {
        UUID id = UUID.randomUUID();
        User principal = new User(id.toString(), "pw", List.of());

        listener.onSuccess(new AuthenticationSuccessEvent(new UsernamePasswordAuthenticationToken(principal, "pw", List.of())));

        verify(loginAttempts).recordSuccess(id);
    }

    @Test
    void successesOfOtherAuthenticationTypesAreIgnored() {
        listener.onSuccess(new AuthenticationSuccessEvent(new UsernamePasswordAuthenticationToken("bored-web", "secret", List.of())));

        verifyNoInteractions(loginAttempts);
    }
}
