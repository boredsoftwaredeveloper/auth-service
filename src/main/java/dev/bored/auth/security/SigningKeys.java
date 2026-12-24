package dev.bored.auth.security;

import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;

import java.util.List;

/**
 * The key used to sign new tokens plus, during a rotation, the previous key that stays published.
 * New tokens always carry {@link #keyId()} in their header, so signing never becomes ambiguous.
 *
 * @param current  signs every new token
 * @param previous published in the JWKS only; {@code null} outside a rotation
 * @author Bored Software Developer
 * @since 2026-12-24
 */
public record SigningKeys(ECKey current, ECKey previous) {

    public String keyId() {
        return current.getKeyID();
    }

    public JWKSet toJwkSet() {
        List<JWK> keys = previous == null ? List.of(current) : List.of(current, previous);
        return new JWKSet(keys);
    }
}
