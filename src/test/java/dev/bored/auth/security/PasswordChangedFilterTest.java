package dev.bored.auth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import dev.bored.auth.service.PasswordEpochs;
import jakarta.servlet.FilterChain;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;

@ExtendWith(MockitoExtension.class)
class PasswordChangedFilterTest {

    private static final Instant RESET = Instant.parse("2026-12-26T09:00:00Z");

    private final UUID accountId = UUID.randomUUID();
    private final FilterChain chain = mock(FilterChain.class);
    private final MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorize");
    private final MockHttpServletResponse response = new MockHttpServletResponse();

    @Mock
    private PasswordEpochs epochs;

    private PasswordChangedFilter filter;

    @BeforeEach
    void setUp() {
        filter = new PasswordChangedFilter(epochs);
        SecurityContextHolder.clearContext();
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    private void signedInAs(String name) {
        User user = new User(name, "", List.of(new SimpleGrantedAuthority("ROLE_USER")));
        SecurityContextHolder.getContext().setAuthentication(UsernamePasswordAuthenticationToken.authenticated(user, null, user.getAuthorities()));
    }

    private MockHttpSession sessionSignedInAt(Instant signedInAt) {
        MockHttpSession session = new MockHttpSession();
        if (signedInAt != null) {
            session.setAttribute(AuthenticatedAtStrategy.ATTRIBUTE, signedInAt);
        }
        request.setSession(session);
        return session;
    }

    private void accountWasResetAt(Instant instant) {
        when(epochs.passwordChangedAt(accountId)).thenReturn(Optional.ofNullable(instant));
    }

    @Test
    void anAccountThatNeverResetKeepsItsSession() throws Exception {
        signedInAs(accountId.toString());
        MockHttpSession session = sessionSignedInAt(RESET.minusSeconds(3600));
        accountWasResetAt(null);

        filter.doFilter(request, response, chain);

        assertThat(session.isInvalid()).isFalse();
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
        verify(chain).doFilter(request, response);
    }

    @Test
    void aSessionSignedInAfterTheResetIsKept() throws Exception {
        signedInAs(accountId.toString());
        MockHttpSession session = sessionSignedInAt(RESET.plusSeconds(1));
        accountWasResetAt(RESET);

        filter.doFilter(request, response, chain);

        assertThat(session.isInvalid()).isFalse();
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
        verify(chain).doFilter(request, response);
    }

    @Test
    void aSignInInTheSameInstantAsTheResetIsKept() throws Exception {
        signedInAs(accountId.toString());
        MockHttpSession session = sessionSignedInAt(RESET);
        accountWasResetAt(RESET);

        filter.doFilter(request, response, chain);

        assertThat(session.isInvalid()).isFalse();
    }

    @Test
    void aSessionSignedInBeforeTheResetIsEndedAndTheRequestCarriesOnAsAnonymous() throws Exception {
        signedInAs(accountId.toString());
        MockHttpSession session = sessionSignedInAt(RESET.minusSeconds(1));
        accountWasResetAt(RESET);

        filter.doFilter(request, response, chain);

        assertThat(session.isInvalid()).isTrue();
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        verify(chain).doFilter(request, response);
    }

    @Test
    void aSessionWithoutASignInTimeCountsAsBeforeTheReset() throws Exception {
        signedInAs(accountId.toString());
        MockHttpSession session = sessionSignedInAt(null);
        accountWasResetAt(RESET);

        filter.doFilter(request, response, chain);

        assertThat(session.isInvalid()).isTrue();
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test
    void aSignedInContextWithoutASessionIsEndedToo() throws Exception {
        signedInAs(accountId.toString());
        accountWasResetAt(RESET);

        filter.doFilter(request, response, chain);

        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        verify(chain).doFilter(request, response);
    }

    @Test
    void authenticationsThatAreNotASignedInPersonAreNeverLookedUp() throws Exception {
        SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("client", "secret", "ROLE_CLIENT"));
        filter.doFilter(request, response, chain);
        SecurityContextHolder.getContext().setAuthentication(
                new AnonymousAuthenticationToken("key", "anonymous", List.of(new SimpleGrantedAuthority("ROLE_ANONYMOUS"))));
        filter.doFilter(request, response, chain);
        SecurityContextHolder.clearContext();
        filter.doFilter(request, response, chain);

        verifyNoInteractions(epochs);
        verify(chain, times(3)).doFilter(request, response);
    }

    @Test
    void aPrincipalThatIsNotAnAccountIdIsLeftAlone() throws Exception {
        signedInAs("someone");
        MockHttpSession session = sessionSignedInAt(RESET.minusSeconds(1));

        filter.doFilter(request, response, chain);

        verifyNoInteractions(epochs);
        assertThat(session.isInvalid()).isFalse();
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        assertThat(authentication).isNotNull();
        verify(chain).doFilter(any(), any());
    }
}
