package dev.bored.auth.config;

import dev.bored.auth.domain.SocialProvider;
import dev.bored.auth.security.DiscardingAuthorizedClientRepository;
import dev.bored.auth.security.GitHubEmailOAuth2UserService;
import dev.bored.auth.security.SocialLoginSuccessHandler;
import dev.bored.auth.service.SocialLoginService;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.ClientHttpRequestFactorySettings;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.oauth2.client.OAuth2LoginConfigurer;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.config.oauth2.client.CommonOAuth2Provider;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.web.client.RestClient;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Sign-in with Google and GitHub. Everything here exists only when at least one provider has both a client id and a
 * secret ({@link SocialLoginEnabled}); until then the application behaves exactly as it did before.
 * <p>
 * The flow: the Angular login page links to {@code /oauth2/authorization/google} (or {@code github}), the provider
 * authenticates the person, and the callback {@code /login/oauth2/code/<provider>} lands in
 * {@link SocialLoginSuccessHandler}, which signs the person in as one of our accounts. Failures send the browser back
 * to the Angular page with the generic sign-in error.
 * </p>
 *
 * @author Bored Software Developer
 * @since 2026-12-25
 */
@Configuration
@Conditional(SocialLoginEnabled.class)
public class SocialLoginConfig {

    private static final String CALLBACK_PATH = "/login/oauth2/code/{registrationId}";
    private static final String GITHUB_EMAILS_URI = "https://api.github.com/user/emails";

    @Bean
    public ClientRegistrationRepository socialClientRegistrations(AuthProperties properties) {
        return new InMemoryClientRegistrationRepository(registrations(properties));
    }

    /**
     * The callback is built from the public issuer URL instead of the incoming request, so it is the same address that
     * was registered with the provider whatever the proxy in front reports.
     */
    static List<ClientRegistration> registrations(AuthProperties properties) {
        AuthProperties.Social social = properties.social();
        String redirectUri = properties.issuer() + CALLBACK_PATH;
        List<ClientRegistration> registrations = new ArrayList<>();
        if (social.google().configured()) {
            registrations.add(CommonOAuth2Provider.GOOGLE.getBuilder(SocialProvider.GOOGLE.id())
                    .clientId(social.google().clientId())
                    .clientSecret(social.google().clientSecret())
                    .redirectUri(redirectUri)
                    .scope("openid", "email", "profile")
                    .build());
        }
        if (social.github().configured()) {
            registrations.add(CommonOAuth2Provider.GITHUB.getBuilder(SocialProvider.GITHUB.id())
                    .clientId(social.github().clientId())
                    .clientSecret(social.github().clientSecret())
                    .redirectUri(redirectUri)
                    .scope("read:user", "user:email")
                    .build());
        }
        return registrations;
    }

    @Bean
    public GitHubEmailOAuth2UserService githubUserService(RestClient.Builder builder) {
        RestClient rest = builder.requestFactory(ClientHttpRequestFactoryBuilder.detect().build(
                        ClientHttpRequestFactorySettings.defaults()
                                .withConnectTimeout(Duration.ofSeconds(3))
                                .withReadTimeout(Duration.ofSeconds(5))))
                .build();
        return new GitHubEmailOAuth2UserService(new DefaultOAuth2UserService(), rest, GITHUB_EMAILS_URI);
    }

    @Bean
    public Customizer<OAuth2LoginConfigurer<HttpSecurity>> socialLoginCustomizer(AuthProperties properties,
                                                                                SocialLoginService socialLogin,
                                                                                GitHubEmailOAuth2UserService githubUserService) {
        String loginPage = properties.frontendUrl() + "/login";
        SavedRequestAwareAuthenticationSuccessHandler continuation = new SavedRequestAwareAuthenticationSuccessHandler();
        // Same destination as after a password sign-in: a saved authorize request first, else the gateway's sign-in.
        continuation.setDefaultTargetUrl(properties.gatewayBaseUrl() + DefaultSecurityConfig.GATEWAY_SIGN_IN_PATH);
        AuthenticationFailureHandler refusal = (request, response, exception) -> response.sendRedirect(loginPage + "?error=sso");
        // The ID token already carries email and email_verified, so skip the extra user-info round trip to Google.
        OidcUserService googleUserService = new OidcUserService();
        googleUserService.setRetrieveUserInfo(userRequest -> false);
        return login -> login
                .loginPage(loginPage)
                .authorizedClientRepository(new DiscardingAuthorizedClientRepository())
                .userInfoEndpoint(userInfo -> userInfo.userService(githubUserService).oidcUserService(googleUserService))
                .successHandler(new SocialLoginSuccessHandler(socialLogin, continuation, refusal))
                .failureHandler(refusal);
    }
}
