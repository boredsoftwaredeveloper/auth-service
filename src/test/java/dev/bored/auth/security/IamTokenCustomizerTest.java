package dev.bored.auth.security;

import dev.bored.auth.domain.AccountStatus;
import dev.bored.auth.domain.Role;
import dev.bored.auth.domain.UserAccount;
import dev.bored.auth.repository.UserAccountRepository;
import dev.bored.auth.support.EcTestKeys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class IamTokenCustomizerTest {

    private static final OAuth2TokenType ID_TOKEN = new OAuth2TokenType("id_token");

    @Mock
    private UserAccountRepository accounts;

    private SigningKeys keys;
    private IamTokenCustomizer customizer;
    private RegisteredClient client;
    private final UUID userId = UUID.randomUUID();

    @BeforeEach
    void setUp() {
        keys = new SigningKeys(EcKeyParser.parse(EcTestKeys.newP256Pem()), null);
        customizer = new IamTokenCustomizer(accounts, keys);
        client = RegisteredClient.withId("c1").clientId("bored-web").clientSecret("secret")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://app.test.example/cb").build();
    }

    private UserAccount account(AccountStatus status, Instant verifiedAt) {
        UserAccount account = new UserAccount("owner@test.example", Set.of(Role.USER, Role.OWNER));
        account.setId(userId);
        account.setStatus(status);
        account.setEmailVerifiedAt(verifiedAt);
        return account;
    }

    private JwtEncodingContext context(OAuth2TokenType type, AuthorizationGrantType grant, OAuth2Authorization authorization) {
        return context(type, grant, authorization, List.of());
    }

    private JwtEncodingContext context(OAuth2TokenType type, AuthorizationGrantType grant, OAuth2Authorization authorization,
                                       List<GrantedAuthority> authorities) {
        JwtEncodingContext.Builder builder = JwtEncodingContext
                .with(JwsHeader.with(SignatureAlgorithm.RS256), JwtClaimsSet.builder().claim("sub", userId.toString()))
                .registeredClient(client)
                .principal(new UsernamePasswordAuthenticationToken(userId.toString(), "n/a", authorities))
                .tokenType(type)
                .authorizationGrantType(grant);
        if (authorization != null) {
            builder.authorization(authorization);
        }
        return builder.build();
    }

    private OAuth2Authorization authorization() {
        return OAuth2Authorization.withRegisteredClient(client).id("auth-1").principalName(userId.toString())
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).build();
    }

    @Test
    void accessTokenGetsTheClaimContractAndEs256Header() {
        when(accounts.findById(userId)).thenReturn(Optional.of(account(AccountStatus.ACTIVE, Instant.now())));
        JwtEncodingContext context = context(OAuth2TokenType.ACCESS_TOKEN, AuthorizationGrantType.AUTHORIZATION_CODE, authorization());

        customizer.customize(context);

        Map<String, Object> claims = context.getClaims().build().getClaims();
        assertThat(claims).containsEntry("aud", List.of("bored-api"))
                .containsEntry("roles", List.of("OWNER", "USER"))
                .containsEntry("email", "owner@test.example")
                .containsEntry("email_verified", true)
                .containsEntry("amr", List.of("pwd"))
                .containsEntry("sid", "auth-1");
        JwsHeader header = context.getJwsHeader().build();
        assertThat(header.getAlgorithm()).isEqualTo(SignatureAlgorithm.ES256);
        assertThat(header.getKeyId()).isEqualTo(keys.keyId());
    }

    @Test
    void aSignInThroughAProviderIsReportedAsFedInsteadOfClaimingAPassword() {
        when(accounts.findById(userId)).thenReturn(Optional.of(account(AccountStatus.ACTIVE, Instant.now())));
        JwtEncodingContext context = context(OAuth2TokenType.ACCESS_TOKEN, AuthorizationGrantType.AUTHORIZATION_CODE, authorization(),
                List.of(new SimpleGrantedAuthority("ROLE_USER"), new SimpleGrantedAuthority(IamTokenCustomizer.FEDERATED_AUTHORITY)));

        customizer.customize(context);

        assertThat(context.getClaims().build().getClaims()).containsEntry("amr", List.of("fed"));
    }

    @Test
    void unverifiedEmailIsReportedAsFalse() {
        when(accounts.findById(userId)).thenReturn(Optional.of(account(AccountStatus.ACTIVE, null)));
        JwtEncodingContext context = context(OAuth2TokenType.ACCESS_TOKEN, AuthorizationGrantType.AUTHORIZATION_CODE, authorization());

        customizer.customize(context);

        assertThat(context.getClaims().build().getClaims()).containsEntry("email_verified", false);
    }

    @Test
    void idTokenKeepsTheClientAsAudienceButGetsTheSameUserClaims() {
        when(accounts.findById(userId)).thenReturn(Optional.of(account(AccountStatus.ACTIVE, Instant.now())));
        JwtEncodingContext context = context(ID_TOKEN, AuthorizationGrantType.AUTHORIZATION_CODE, authorization());

        customizer.customize(context);

        Map<String, Object> claims = context.getClaims().build().getClaims();
        assertThat(claims).doesNotContainKey("aud").containsEntry("roles", List.of("OWNER", "USER"));
        assertThat(context.getJwsHeader().build().getKeyId()).isEqualTo(keys.keyId());
    }

    @Test
    void omitsSessionIdWhenThereIsNoAuthorization() {
        when(accounts.findById(userId)).thenReturn(Optional.of(account(AccountStatus.ACTIVE, null)));
        JwtEncodingContext context = context(OAuth2TokenType.ACCESS_TOKEN, AuthorizationGrantType.AUTHORIZATION_CODE, null);

        customizer.customize(context);

        assertThat(context.getClaims().build().getClaims()).doesNotContainKey("sid");
    }

    @Test
    void refreshTokensAreLeftAlone() {
        JwtEncodingContext context = context(OAuth2TokenType.REFRESH_TOKEN, AuthorizationGrantType.REFRESH_TOKEN, null);

        customizer.customize(context);

        verifyNoInteractions(accounts);
        assertThat(context.getClaims().build().getClaims()).doesNotContainKey("roles");
    }

    @Test
    void clientCredentialsTokensAreLeftAlone() {
        JwtEncodingContext context = context(OAuth2TokenType.ACCESS_TOKEN, AuthorizationGrantType.CLIENT_CREDENTIALS, null);

        customizer.customize(context);

        verifyNoInteractions(accounts);
    }

    @Test
    void unknownAccountCannotGetTokens() {
        when(accounts.findById(userId)).thenReturn(Optional.empty());
        JwtEncodingContext context = context(OAuth2TokenType.ACCESS_TOKEN, AuthorizationGrantType.AUTHORIZATION_CODE, authorization());

        assertThatThrownBy(() -> customizer.customize(context))
                .isInstanceOfSatisfying(OAuth2AuthenticationException.class,
                        error -> assertThat(error.getError().getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_GRANT));
    }

    @Test
    void disabledAccountCannotGetTokens() {
        when(accounts.findById(userId)).thenReturn(Optional.of(account(AccountStatus.DISABLED, null)));
        JwtEncodingContext context = context(OAuth2TokenType.ACCESS_TOKEN, AuthorizationGrantType.AUTHORIZATION_CODE, authorization());

        assertThatThrownBy(() -> customizer.customize(context)).isInstanceOf(OAuth2AuthenticationException.class);
    }
}
