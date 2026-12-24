package dev.bored.auth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class TokensTest {

    @Test
    void tokensAreUrlSafe256BitValuesThatDiffer() {
        String first = Tokens.newToken();

        assertThat(first).matches("[A-Za-z0-9_-]{43}");
        assertThat(Tokens.newToken()).isNotEqualTo(first);
    }

    @Test
    void sha256HexMatchesTheKnownVector() {
        assertThat(Tokens.sha256Hex("abc")).isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    @Test
    void anUnavailableDigestAlgorithmFailsLoudly() {
        assertThatThrownBy(() -> Tokens.hexDigest("NO-SUCH-ALGORITHM", "abc")).isInstanceOf(IllegalStateException.class);
    }
}
