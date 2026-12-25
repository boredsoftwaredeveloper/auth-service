package dev.bored.auth.security;

import dev.bored.auth.domain.AccountStatus;
import dev.bored.auth.domain.Role;
import dev.bored.auth.domain.UserAccount;
import dev.bored.auth.repository.UserAccountRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Shapes every access token and ID token: ES256 with the current key id, and the claim contract that the
 * resource servers rely on ({@code aud}, {@code roles}, {@code email}, {@code email_verified}, {@code amr},
 * {@code sid}). Claims come from the database at issue time, so they are fresh on every refresh. An account
 * that no longer exists or is not active cannot obtain tokens.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Component
@RequiredArgsConstructor
public class IamTokenCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {

    /** Audience resource servers must require. */
    public static final String API_AUDIENCE = "bored-api";

    /** Marks a sign-in through Google or GitHub, so tokens report {@code amr: fed} instead of claiming a password. */
    public static final String FEDERATED_AUTHORITY = "AMR_FED";

    private static final OAuth2TokenType ID_TOKEN = new OAuth2TokenType(OidcParameterNames.ID_TOKEN);

    private final UserAccountRepository accounts;
    private final SigningKeys signingKeys;

    @Override
    @Transactional(readOnly = true)
    public void customize(JwtEncodingContext context) {
        boolean accessToken = OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType());
        if (!accessToken && !ID_TOKEN.equals(context.getTokenType())) {
            return;
        }
        if (AuthorizationGrantType.CLIENT_CREDENTIALS.equals(context.getAuthorizationGrantType())) {
            return;
        }

        UserAccount account = accounts.findById(UUID.fromString(context.getPrincipal().getName()))
                .filter(found -> found.getStatus() == AccountStatus.ACTIVE)
                .orElseThrow(() -> new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT)));

        context.getJwsHeader().algorithm(SignatureAlgorithm.ES256).keyId(signingKeys.keyId());

        // ArrayList on purpose: token claims are stored as JSON and reloaded on refresh, and Spring Security's
        // Jackson allow-list accepts ArrayList but rejects List.of(...).
        JwtClaimsSet.Builder claims = context.getClaims();
        if (accessToken) {
            claims.audience(new ArrayList<>(List.of(API_AUDIENCE)));
        }
        claims.claim("roles", new ArrayList<>(account.getRoles().stream().map(Role::name).sorted().toList()))
                .claim("email", account.getEmail())
                .claim("email_verified", account.getEmailVerifiedAt() != null)
                .claim("amr", new ArrayList<>(List.of(isFederated(context) ? "fed" : "pwd")));
        OAuth2Authorization authorization = context.getAuthorization();
        // Only the access token carries the revocation id. The ID token's own sid is Spring's (a hash of the auth session) and
        // RP-initiated logout checks it against that session: overwriting it makes every logout fail with invalid_token.
        if (accessToken && authorization != null) {
            claims.claim("sid", authorization.getId());
        }
    }

    private static boolean isFederated(JwtEncodingContext context) {
        Authentication principal = context.getPrincipal();
        return principal.getAuthorities().stream().anyMatch(authority -> FEDERATED_AUTHORITY.equals(authority.getAuthority()));
    }
}
