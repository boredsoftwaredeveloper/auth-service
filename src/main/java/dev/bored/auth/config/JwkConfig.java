package dev.bored.auth.config;

import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import dev.bored.auth.security.EcKeyParser;
import dev.bored.auth.security.SigningKeys;
import dev.bored.common.util.StringUtils;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;

/**
 * Token signing keys. The private key comes from Secret Manager as {@code JWT_KEY_CURRENT}. To rotate, set
 * {@code JWT_KEY_PREVIOUS} to the old key and {@code JWT_KEY_CURRENT} to a new one, redeploy, and drop the
 * previous key once its last token has expired. Spring Authorization Server publishes the public halves at
 * {@code /oauth2/jwks}.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Configuration
public class JwkConfig {

    @Bean
    public SigningKeys signingKeys(AuthProperties properties) {
        String previous = properties.keys().previous();
        return new SigningKeys(
                EcKeyParser.parse(properties.keys().current()),
                StringUtils.isNotBlank(previous) ? EcKeyParser.parse(previous) : null);
    }

    @Bean
    public JWKSource<SecurityContext> jwkSource(SigningKeys signingKeys) {
        return new ImmutableJWKSet<>(signingKeys.toJwkSet());
    }

    /** Verifies this service's own tokens, for example on {@code /userinfo}. */
    @Bean
    public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
        return OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
    }
}
