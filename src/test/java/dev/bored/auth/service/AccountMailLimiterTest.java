package dev.bored.auth.service;

import static org.assertj.core.api.Assertions.assertThat;

import dev.bored.auth.security.SlidingWindowRateLimiter;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class AccountMailLimiterTest {

    private final Clock clock = Clock.fixed(Instant.parse("2026-12-26T10:00:00Z"), ZoneOffset.UTC);
    private final AccountMailLimiter limiter = new AccountMailLimiter(new SlidingWindowRateLimiter(clock));

    @Test
    void anAccountGetsItsHourlyBudgetPerKindOfEmail() {
        UUID account = UUID.randomUUID();

        assertThat(limiter.tryAcquire("reset", account, 2)).isTrue();
        assertThat(limiter.tryAcquire("reset", account, 2)).isTrue();
        assertThat(limiter.tryAcquire("reset", account, 2)).isFalse();
    }

    @Test
    void theKindsAndTheAccountsDoNotShareABudget() {
        UUID account = UUID.randomUUID();
        limiter.tryAcquire("reset", account, 1);

        assertThat(limiter.tryAcquire("verification", account, 1)).as("another kind").isTrue();
        assertThat(limiter.tryAcquire("reset", UUID.randomUUID(), 1)).as("another account").isTrue();
        assertThat(limiter.tryAcquire("reset", account, 1)).as("the same kind again").isFalse();
    }
}
