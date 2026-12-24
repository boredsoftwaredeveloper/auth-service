package dev.bored.auth.security;

import dev.bored.auth.config.AuthProperties;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.UUID;

/**
 * Registers the {@code bored-web} client (the api-gateway acting as the Angular app's BFF) at startup. Running it
 * on every start keeps the client in step with configuration, for example after a secret or domain change.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Component
@RequiredArgsConstructor
public class RegisteredClientSeeder implements ApplicationRunner {

    /** Path the gateway's Spring Security OAuth2 client uses for the registration id {@code bored}. */
    static final String REDIRECT_PATH = "/login/oauth2/code/bored";

    private final RegisteredClientRepository repository;
    private final PasswordEncoder passwordEncoder;
    private final AuthProperties properties;

    @Override
    public void run(ApplicationArguments args) {
        String clientId = properties.client().id();
        RegisteredClient existing = repository.findByClientId(clientId);

        RegisteredClient client = RegisteredClient.withId(existing != null ? existing.getId() : UUID.randomUUID().toString())
                .clientId(clientId)
                .clientName("Bored web (BFF)")
                .clientSecret(passwordEncoder.encode(properties.client().secret()))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUri(properties.gatewayBaseUrl() + REDIRECT_PATH)
                .postLogoutRedirectUri(properties.frontendUrl())
                .scope(OidcScopes.OPENID)
                .scope(OidcScopes.PROFILE)
                .scope(OidcScopes.EMAIL)
                .clientSettings(ClientSettings.builder()
                        .requireProofKey(true)
                        .requireAuthorizationConsent(false)
                        .build())
                .tokenSettings(TokenSettings.builder()
                        .accessTokenFormat(OAuth2TokenFormat.SELF_CONTAINED)
                        .accessTokenTimeToLive(Duration.ofMinutes(15))
                        .refreshTokenTimeToLive(Duration.ofDays(30))
                        .reuseRefreshTokens(false)
                        .idTokenSignatureAlgorithm(SignatureAlgorithm.ES256)
                        .build())
                .build();
        repository.save(client);
    }
}
