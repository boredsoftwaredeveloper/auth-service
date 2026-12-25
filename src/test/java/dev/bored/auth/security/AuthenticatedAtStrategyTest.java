package dev.bored.auth.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.TestingAuthenticationToken;

class AuthenticatedAtStrategyTest {

    private static final Instant NOW = Instant.parse("2026-12-26T10:00:00Z");

    private final AuthenticatedAtStrategy strategy = new AuthenticatedAtStrategy(Clock.fixed(NOW, ZoneOffset.UTC));
    private final MockHttpServletRequest request = new MockHttpServletRequest();

    @Test
    void theMomentOfSignInIsKeptInTheSession() {
        MockHttpSession session = new MockHttpSession();
        session.setAttribute(AuthenticatedAtStrategy.ATTRIBUTE, NOW.minusSeconds(600));
        request.setSession(session);

        strategy.onAuthentication(new TestingAuthenticationToken("user", "n/a"), request, new MockHttpServletResponse());

        assertThat(session.getAttribute(AuthenticatedAtStrategy.ATTRIBUTE)).isEqualTo(NOW);
    }

    @Test
    void aSignInWithoutASessionYetCreatesOne() {
        strategy.onAuthentication(new TestingAuthenticationToken("user", "n/a"), request, new MockHttpServletResponse());

        assertThat(request.getSession(false)).isNotNull();
        assertThat(request.getSession(false).getAttribute(AuthenticatedAtStrategy.ATTRIBUTE)).isEqualTo(NOW);
    }
}
