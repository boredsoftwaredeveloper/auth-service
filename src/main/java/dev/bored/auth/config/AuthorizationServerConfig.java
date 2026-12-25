package dev.bored.auth.config;

import dev.bored.auth.repository.ConsumedRefreshTokenRepository;
import dev.bored.auth.security.CachingRegisteredClientRepository;
import dev.bored.auth.security.CsrfCookieFilter;
import dev.bored.auth.security.PasswordChangedFilter;
import dev.bored.auth.security.ReuseDetectingAuthorizationService;
import dev.bored.auth.security.SpaCsrfCustomizer;
import dev.bored.auth.service.PasswordEpochs;
import dev.bored.auth.service.RevocationService;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.server.authorization.InMemoryOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;

import java.time.Clock;
import java.time.Duration;

/**
 * The OAuth2 / OpenID Connect endpoints ({@code /oauth2/*}, {@code /.well-known/*}, {@code /userinfo}, ...) via
 * Spring Authorization Server, stored in the {@code iam} schema. There is no login page here: an unauthenticated
 * browser request is sent to the Angular app's {@code /login} route.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Configuration
public class AuthorizationServerConfig {

    /** How long the registered client is kept in memory; it only changes when the seeder runs at startup. */
    private static final Duration CLIENT_CACHE_TTL = Duration.ofMinutes(5);

    @Bean
    @Order(1)
    public SecurityFilterChain authorizationServerSecurityFilterChain(HttpSecurity http, AuthProperties properties,
                                                                      PasswordEpochs passwordEpochs)
            throws Exception {
        OAuth2AuthorizationServerConfigurer authorizationServer = OAuth2AuthorizationServerConfigurer.authorizationServer();
        http.securityMatcher(authorizationServer.getEndpointsMatcher())
                .with(authorizationServer, configurer -> configurer.oidc(Customizer.withDefaults()))
                .authorizeHttpRequests(authorize -> authorize.anyRequest().authenticated())
                .csrf(new SpaCsrfCustomizer(properties.csrfCookieName()))
                // A sign-in session that began before the last password reset must not issue codes: it goes to the login page.
                .addFilterAfter(new PasswordChangedFilter(passwordEpochs), SecurityContextHolderFilter.class)
                .addFilterAfter(new CsrfCookieFilter(), BasicAuthenticationFilter.class)
                .exceptionHandling(exceptions -> exceptions.defaultAuthenticationEntryPointFor(
                        new LoginUrlAuthenticationEntryPoint(properties.frontendUrl() + "/login"),
                        new MediaTypeRequestMatcher(MediaType.TEXT_HTML)))
                .oauth2ResourceServer(resourceServer -> resourceServer.jwt(Customizer.withDefaults()));
        return http.build();
    }

    @Bean
    public AuthorizationServerSettings authorizationServerSettings(AuthProperties properties) {
        return AuthorizationServerSettings.builder().issuer(properties.issuer()).build();
    }

    @Bean
    public RegisteredClientRepository registeredClientRepository(JdbcTemplate jdbcTemplate, Clock clock) {
        return new CachingRegisteredClientRepository(new JdbcRegisteredClientRepository(jdbcTemplate), clock, CLIENT_CACHE_TTL);
    }

    @Bean
    public OAuth2AuthorizationService authorizationService(JdbcTemplate jdbcTemplate,
                                                           RegisteredClientRepository registeredClientRepository,
                                                           ConsumedRefreshTokenRepository consumedRefreshTokens,
                                                           RevocationService revocations,
                                                           AuthProperties properties,
                                                           Clock clock) {
        return new ReuseDetectingAuthorizationService(
                new JdbcOAuth2AuthorizationService(jdbcTemplate, registeredClientRepository),
                consumedRefreshTokens, revocations, properties, clock);
    }

    /** Consent is never asked for (the only client is first-party), so nothing is stored: this skips a database read per authorize request. */
    @Bean
    public OAuth2AuthorizationConsentService authorizationConsentService() {
        return new InMemoryOAuth2AuthorizationConsentService();
    }
}
