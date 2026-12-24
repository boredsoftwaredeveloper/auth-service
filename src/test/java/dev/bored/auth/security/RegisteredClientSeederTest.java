package dev.bored.auth.security;

import dev.bored.auth.config.AuthProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class RegisteredClientSeederTest {

    @Mock
    private RegisteredClientRepository repository;
    @Mock
    private PasswordEncoder encoder;

    private RegisteredClientSeeder seeder;

    @BeforeEach
    void setUp() {
        AuthProperties properties = new AuthProperties("https://auth.test.example", "https://app.test.example",
                "https://api.test.example", "", new AuthProperties.Client("bored-web", "plain-secret"),
                new AuthProperties.Keys("pem", null), new AuthProperties.Accounts(5, Duration.ofMinutes(15), Duration.ofHours(24)));
        when(encoder.encode("plain-secret")).thenReturn("{enc}hashed");
        seeder = new RegisteredClientSeeder(repository, encoder, properties);
    }

    private RegisteredClient seeded() {
        seeder.run(null);
        ArgumentCaptor<RegisteredClient> captor = ArgumentCaptor.forClass(RegisteredClient.class);
        verify(repository).save(captor.capture());
        return captor.getValue();
    }

    @Test
    void registersTheBffClientWithPkceAndShortLivedRotatingTokens() {
        RegisteredClient client = seeded();

        assertThat(client.getClientId()).isEqualTo("bored-web");
        assertThat(client.getClientSecret()).isEqualTo("{enc}hashed");
        assertThat(client.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
        assertThat(client.getAuthorizationGrantTypes())
                .containsExactlyInAnyOrder(AuthorizationGrantType.AUTHORIZATION_CODE, AuthorizationGrantType.REFRESH_TOKEN);
        assertThat(client.getRedirectUris()).containsExactly("https://api.test.example/login/oauth2/code/bored");
        assertThat(client.getPostLogoutRedirectUris()).containsExactly("https://app.test.example");
        assertThat(client.getScopes()).containsExactlyInAnyOrder("openid", "profile", "email");
        assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
        assertThat(client.getClientSettings().isRequireAuthorizationConsent()).isFalse();
        assertThat(client.getTokenSettings().getAccessTokenTimeToLive()).isEqualTo(Duration.ofMinutes(15));
        assertThat(client.getTokenSettings().getRefreshTokenTimeToLive()).isEqualTo(Duration.ofDays(30));
        assertThat(client.getTokenSettings().isReuseRefreshTokens()).isFalse();
        assertThat(client.getTokenSettings().getAccessTokenFormat()).isEqualTo(OAuth2TokenFormat.SELF_CONTAINED);
        assertThat(client.getTokenSettings().getIdTokenSignatureAlgorithm()).isEqualTo(SignatureAlgorithm.ES256);
    }

    @Test
    void keepsTheExistingRegistrationIdOnRestart() {
        RegisteredClient existing = RegisteredClient.withId("existing-id").clientId("bored-web").clientSecret("old")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).redirectUri("https://old.example/cb").build();
        when(repository.findByClientId("bored-web")).thenReturn(existing);

        assertThat(seeded().getId()).isEqualTo("existing-id");
    }

    @Test
    void createsANewIdWhenTheClientIsNotRegisteredYet() {
        assertThat(seeded().getId()).isNotBlank();
    }
}
