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
        return new AuthProperties("https://auth.test.example", "https://app.test.example", "https://api.test.example", "__Host-XSRF-TOKEN",
                new AuthProperties.Client("bored-web", "plain-secret"), new AuthProperties.Keys("pem", null),
                new AuthProperties.Accounts(5, Duration.ofMinutes(15), Duration.ofHours(24), 3),
                new AuthProperties.RateLimit(1, 10, 5, 5, 30),
                new AuthProperties.Tokens(Duration.ofSeconds(10), Duration.ofDays(31), Duration.ofMinutes(16)),
                new AuthProperties.Mail(false, "no-reply@test.example", "Bored Test"));
    }
}
