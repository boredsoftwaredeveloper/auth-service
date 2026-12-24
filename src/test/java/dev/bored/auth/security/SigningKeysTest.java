package dev.bored.auth.security;

import com.nimbusds.jose.jwk.ECKey;
import dev.bored.auth.support.EcTestKeys;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class SigningKeysTest {

    private final ECKey current = EcKeyParser.parse(EcTestKeys.newP256Pem());
    private final ECKey previous = EcKeyParser.parse(EcTestKeys.newP256Pem());

    @Test
    void signsWithTheCurrentKeyId() {
        assertThat(new SigningKeys(current, null).keyId()).isEqualTo(current.getKeyID());
    }

    @Test
    void publishesOnlyTheCurrentKeyOutsideARotation() {
        assertThat(new SigningKeys(current, null).toJwkSet().getKeys()).hasSize(1);
    }

    @Test
    void publishesBothKeysDuringARotation() {
        SigningKeys keys = new SigningKeys(current, previous);

        assertThat(keys.toJwkSet().getKeys()).extracting(key -> key.getKeyID())
                .containsExactly(current.getKeyID(), previous.getKeyID());
        assertThat(keys.keyId()).isEqualTo(current.getKeyID());
    }

    @Test
    void publicJwksNeverContainsPrivateKeyMaterial() {
        SigningKeys keys = new SigningKeys(current, previous);

        assertThat(keys.toJwkSet().toPublicJWKSet().getKeys()).allMatch(key -> !key.isPrivate());
    }
}
