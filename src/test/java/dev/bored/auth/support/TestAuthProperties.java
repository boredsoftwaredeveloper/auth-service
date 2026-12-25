package dev.bored.auth.support;

import dev.bored.auth.config.AuthProperties;

import java.time.Duration;

/**
 * One place to build {@link AuthProperties} for unit tests.
 */
public final class TestAuthProperties {

    private TestAuthProperties() {
    }

    public static AuthProperties create() {
        return create(new AuthProperties.Social(new AuthProperties.Provider(null, null), new AuthProperties.Provider(null, null)));
    }

    public static AuthProperties create(AuthProperties.Social social) {
        return create(social, new AuthProperties.Accounts(5, Duration.ofMinutes(15), Duration.ofHours(24), 3, Duration.ofHours(24), 3));
    }

    /** The defaults, with a different lifetime for password reset links. */
    public static AuthProperties withResetTtl(Duration resetTtl) {
        return create(new AuthProperties.Social(new AuthProperties.Provider(null, null), new AuthProperties.Provider(null, null)),
                new AuthProperties.Accounts(5, Duration.ofMinutes(15), Duration.ofHours(24), 3, resetTtl, 3));
    }

    private static AuthProperties create(AuthProperties.Social social, AuthProperties.Accounts accounts) {
        return new AuthProperties("https://auth.test.example", "https://app.test.example", "https://api.test.example", "__Host-XSRF-TOKEN",
                new AuthProperties.Client("bored-web", "plain-secret"), new AuthProperties.Keys("pem", null),
                accounts,
                new AuthProperties.RateLimit(1, 10, 5, 5, 30, 20, 5, 30),
                new AuthProperties.Tokens(Duration.ofSeconds(10), Duration.ofDays(31), Duration.ofMinutes(16)),
                new AuthProperties.Mail(false, "no-reply@test.example", "Bored Test"),
                social);
    }
}
