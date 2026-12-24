package dev.bored.auth.security;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.ECKey;
import dev.bored.auth.support.EcTestKeys;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EcKeyParserTest {

    @Test
    void derivesTheMatchingPublicKeyFromThePrivateKey() throws Exception {
        KeyPair pair = EcTestKeys.generate("secp256r1");

        ECKey key = EcKeyParser.parse(EcTestKeys.pem(pair));

        assertThat(key.toECPublicKey().getW()).isEqualTo(((ECPublicKey) pair.getPublic()).getW());
        assertThat(key.isPrivate()).isTrue();
        assertThat(key.getAlgorithm()).isEqualTo(JWSAlgorithm.ES256);
        assertThat(key.getKeyID()).isNotBlank();
    }

    @Test
    void keyIdIsStableForTheSameKeyAndDiffersBetweenKeys() {
        String pem = EcTestKeys.newP256Pem();

        assertThat(EcKeyParser.parse(pem).getKeyID()).isEqualTo(EcKeyParser.parse(pem).getKeyID());
        assertThat(EcKeyParser.parse(pem).getKeyID()).isNotEqualTo(EcKeyParser.parse(EcTestKeys.newP256Pem()).getKeyID());
    }

    @Test
    void rejectsKeysOnOtherCurves() {
        String pem = EcTestKeys.pem(EcTestKeys.generate("secp384r1"));

        assertThatThrownBy(() -> EcKeyParser.parse(pem)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rejectsTextThatIsNotAKey() {
        assertThatThrownBy(() -> EcKeyParser.parse("not a key")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void errorMessageDoesNotEchoKeyMaterial() {
        String pem = EcTestKeys.pem(EcTestKeys.generate("secp384r1"));
        String body = pem.lines().skip(1).findFirst().orElseThrow();

        assertThatThrownBy(() -> EcKeyParser.parse(pem))
                .satisfies(error -> assertThat(error.getMessage()).doesNotContain(body));
    }
}
