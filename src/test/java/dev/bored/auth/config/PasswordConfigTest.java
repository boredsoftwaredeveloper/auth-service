package dev.bored.auth.config;

import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;

class PasswordConfigTest {

    private final PasswordEncoder encoder = new PasswordConfig().passwordEncoder();

    @Test
    void newPasswordsUseArgon2AndVerify() {
        String hash = encoder.encode("S3cret-passw0rd!");

        assertThat(hash).startsWith("{argon2@SpringSecurity_v5_8}");
        assertThat(encoder.matches("S3cret-passw0rd!", hash)).isTrue();
        assertThat(encoder.matches("wrong", hash)).isFalse();
        assertThat(encoder.upgradeEncoding(hash)).isFalse();
    }

    @Test
    void migratedBcryptHashesStillVerifyAndAreFlaggedForUpgrade() {
        String legacy = "{bcrypt}" + new BCryptPasswordEncoder().encode("S3cret-passw0rd!");

        assertThat(encoder.matches("S3cret-passw0rd!", legacy)).isTrue();
        assertThat(encoder.upgradeEncoding(legacy)).isTrue();
    }

    @Test
    void clockIsUtc() {
        assertThat(new PasswordConfig().clock().getZone().getId()).isEqualTo("Z");
    }
}
