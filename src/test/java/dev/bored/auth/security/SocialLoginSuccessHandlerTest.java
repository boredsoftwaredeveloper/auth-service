package dev.bored.auth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import dev.bored.auth.domain.Role;
import dev.bored.auth.domain.SocialProvider;
import dev.bored.auth.domain.UserAccount;
import dev.bored.auth.service.SocialLoginException;
import dev.bored.auth.service.SocialLoginException.Reason;
import dev.bored.auth.service.SocialLoginService;
import dev.bored.auth.service.SocialProfile;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.WebAuthenticationDetails;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;

@ExtendWith(MockitoExtension.class)
class SocialLoginSuccessHandlerTest {

    private static final UUID ACCOUNT_ID = UUID.randomUUID();

    @Mock
    private SocialLoginService socialLogin;
    @Mock
    private AuthenticationSuccessHandler continuation;
    @Mock
    private AuthenticationFailureHandler refusal;

    private SocialLoginSuccessHandler handler;
    private MockHttpServletRequest request;
    private MockHttpServletResponse response;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        handler = new SocialLoginSuccessHandler(socialLogin, continuation, refusal);
        request = new MockHttpServletRequest("GET", "/login/oauth2/code/google");
        response = new MockHttpServletResponse();
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    /** What Spring Security hands over after the provider has authenticated the person. */
    private static OAuth2AuthenticationToken provider(String registrationId, Map<String, Object> attributes, String nameAttribute) {
        DefaultOAuth2User user = new DefaultOAuth2User(List.of(new SimpleGrantedAuthority("OAUTH2_USER")), attributes, nameAttribute);
        return new OAuth2AuthenticationToken(user, user.getAuthorities(), registrationId);
    }

    private static UserAccount account(Role... roles) {
        UserAccount account = new UserAccount("a@test.example", Set.of(roles));
        account.setId(ACCOUNT_ID);
        return account;
    }

    private Authentication signedIn() {
        return SecurityContextHolder.getContext().getAuthentication();
    }

    @Test
    void aGoogleSignInBecomesAPasswordlessSessionForOurAccountAndTheFlowCarriesOn() throws Exception {
        when(socialLogin.signIn(new SocialProfile(SocialProvider.GOOGLE, "g-1", "a@test.example", true)))
                .thenReturn(account(Role.USER, Role.OWNER));
        Authentication google = provider("google", Map.of("sub", "g-1", "email", "a@test.example", "email_verified", true), "sub");

        handler.onAuthenticationSuccess(request, response, google);

        Authentication signedIn = signedIn();
        assertThat(signedIn.getName()).isEqualTo(ACCOUNT_ID.toString());
        assertThat(signedIn.isAuthenticated()).isTrue();
        assertThat(signedIn.getAuthorities()).extracting(GrantedAuthority::getAuthority)
                .containsExactlyInAnyOrder("ROLE_USER", "ROLE_OWNER", IamTokenCustomizer.FEDERATED_AUTHORITY);
        assertThat(signedIn.getPrincipal()).isInstanceOfSatisfying(User.class, user -> assertThat(user.getPassword()).isNull());
        assertThat(signedIn.getDetails()).isInstanceOf(WebAuthenticationDetails.class);
        SecurityContext stored = (SecurityContext) request.getSession()
                .getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        assertThat(stored.getAuthentication()).isSameAs(signedIn);
        verify(continuation).onAuthenticationSuccess(request, response, signedIn);
        verifyNoInteractions(refusal);
    }

    @Test
    void aGitHubSignInIdentifiesThePersonByTheNumericIdAndNeverByTheLoginName() throws Exception {
        when(socialLogin.signIn(new SocialProfile(SocialProvider.GITHUB, "4242", "o@test.example", true)))
                .thenReturn(account(Role.USER));
        Authentication github = provider("github",
                Map.of("id", 4242, "login", "octo", "email", "o@test.example", "email_verified", true), "id");

        handler.onAuthenticationSuccess(request, response, github);

        assertThat(signedIn().getName()).isEqualTo(ACCOUNT_ID.toString());
        verify(continuation).onAuthenticationSuccess(request, response, signedIn());
    }

    @Test
    void anAddressThatIsNotExplicitlyVerifiedIsPassedOnAsUnverified() throws Exception {
        when(socialLogin.signIn(new SocialProfile(SocialProvider.GOOGLE, "g-1", "a@test.example", false)))
                .thenThrow(new SocialLoginException(Reason.EMAIL_NOT_VERIFIED));
        Authentication google = provider("google", Map.of("sub", "g-1", "email", "a@test.example", "email_verified", "true"), "sub");

        handler.onAuthenticationSuccess(request, response, google);

        verify(refusal).onAuthenticationFailure(eq(request), eq(response), any(BadCredentialsException.class));
        verifyNoInteractions(continuation);
    }

    static Stream<RuntimeException> failures() {
        return Stream.of(new SocialLoginException(Reason.EMAIL_NOT_VERIFIED), new SocialLoginException(Reason.ACCOUNT_UNAVAILABLE),
                new IllegalStateException("database down"));
    }

    @ParameterizedTest
    @MethodSource("failures")
    void anyFailureEndsTheSessionAndLeavesNobodySignedIn(RuntimeException failure) throws Exception {
        Authentication google = provider("google", Map.of("sub", "g-1", "email", "a@test.example", "email_verified", true), "sub");
        // Spring saved the provider's authentication before calling the handler: a refusal must not leave it behind.
        MockHttpSession session = new MockHttpSession();
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, new SecurityContextImpl(google));
        request.setSession(session);
        SecurityContextHolder.setContext(new SecurityContextImpl(google));
        when(socialLogin.signIn(any())).thenThrow(failure);

        handler.onAuthenticationSuccess(request, response, google);

        assertThat(session.isInvalid()).isTrue();
        assertThat(signedIn()).isNull();
        verify(refusal).onAuthenticationFailure(eq(request), eq(response), any(BadCredentialsException.class));
        verifyNoInteractions(continuation);
    }

    static Stream<Authentication> unusableAuthentications() {
        return Stream.of(
                provider("gitlab", Map.of("sub", "1"), "sub"),
                provider("google", Map.of("email", "a@test.example", "email_verified", true), "email"),
                provider("github", Map.of("login", "octo", "email_verified", true), "login"),
                new TestingAuthenticationToken("someone", "password"));
    }

    @ParameterizedTest
    @MethodSource("unusableAuthentications")
    void anAnswerWeCannotTrustIsRefusedWithoutAskingTheService(Authentication authentication) throws Exception {
        handler.onAuthenticationSuccess(request, response, authentication);

        verifyNoInteractions(socialLogin, continuation);
        verify(refusal).onAuthenticationFailure(eq(request), eq(response), any(BadCredentialsException.class));
        assertThat(signedIn()).isNull();
    }
}
