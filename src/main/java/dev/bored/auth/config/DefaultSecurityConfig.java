package dev.bored.auth.config;

import dev.bored.auth.security.AuthenticatedAtStrategy;
import dev.bored.auth.security.CsrfCookieFilter;
import dev.bored.auth.security.EmailNotVerifiedException;
import dev.bored.auth.security.OriginCheckFilter;
import dev.bored.auth.security.PasswordChangedFilter;
import dev.bored.auth.security.RateLimitFilter;
import dev.bored.auth.security.RateLimiter;
import dev.bored.auth.security.SpaCsrfCustomizer;
import dev.bored.auth.service.PasswordEpochs;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.oauth2.client.OAuth2LoginConfigurer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.csrf.CsrfFilter;

import java.time.Clock;

/**
 * Everything outside the OAuth2 endpoints: health probes, and the form-login processing endpoint that the
 * Angular login page posts to. The page itself lives in the Angular app, so the login URL, the failure URL and
 * the CSRF cookie are all wired to it. After a successful login Spring continues the saved
 * {@code /oauth2/authorize} request, or starts the gateway's sign-in when the popup was opened directly.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Configuration
@EnableConfigurationProperties(AuthProperties.class)
public class DefaultSecurityConfig {

    /** The gateway's entry point for its {@code bored} client registration. */
    static final String GATEWAY_SIGN_IN_PATH = "/oauth2/authorization/bored";

    @Bean
    @Order(2)
    public SecurityFilterChain defaultSecurityFilterChain(HttpSecurity http, AuthProperties properties,
                                                          RateLimiter rateLimiter, PasswordEpochs passwordEpochs, Clock clock,
                                                          ObjectProvider<Customizer<OAuth2LoginConfigurer<HttpSecurity>>> socialLogin) throws Exception {
        String loginPage = properties.frontendUrl() + "/login";
        http.authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/actuator/health", "/actuator/health/**", "/actuator/info").permitAll()
                        .requestMatchers("/api/csrf", "/api/register", "/api/verify-email", "/api/verify-email/resend", "/api/forgot-password", "/api/reset-password", "/api/revoked-sessions").permitAll()
                        .anyRequest().authenticated())
                .cors(Customizer.withDefaults())
                .formLogin(login -> login
                        .loginPage(loginPage)
                        .loginProcessingUrl("/login")
                        // A sign-in from the popup has no saved authorize request, so start the gateway's sign-in: it
                        // comes straight back with a code because this session is now authenticated. A saved OAuth
                        // request still takes priority (alwaysUse = false).
                        .defaultSuccessUrl(properties.gatewayBaseUrl() + GATEWAY_SIGN_IN_PATH, false)
                        // A redirect only: nothing about the failure is stored in a session, and the reason is
                        // limited to what the user may learn after a correct password.
                        .failureHandler((request, response, exception) -> response.sendRedirect(
                                loginPage + (exception instanceof EmailNotVerifiedException ? "?error=unverified" : "?error"))))
                .csrf(new SpaCsrfCustomizer(properties.csrfCookieName()))
                // Every sign-in (the form, Google, GitHub) records when it happened; a session that began before the last
                // password reset is ended by PasswordChangedFilter.
                .sessionManagement(session -> session.addSessionAuthenticationStrategy(new AuthenticatedAtStrategy(clock)))
                .addFilterAfter(new PasswordChangedFilter(passwordEpochs), SecurityContextHolderFilter.class)
                .addFilterBefore(new OriginCheckFilter(properties.frontendUrl()), CsrfFilter.class)
                .addFilterBefore(new RateLimitFilter(rateLimiter, properties), OriginCheckFilter.class)
                .addFilterAfter(new CsrfCookieFilter(), BasicAuthenticationFilter.class)
                .headers(headers -> headers.contentSecurityPolicy(
                        csp -> csp.policyDirectives("default-src 'none'; frame-ancestors 'none'")));
        // Google and GitHub sign-in exists only when a provider is configured (see SocialLoginConfig).
        Customizer<OAuth2LoginConfigurer<HttpSecurity>> social = socialLogin.getIfAvailable();
        if (social != null) {
            http.oauth2Login(social);
        }
        return http.build();
    }
}
