package dev.bored.auth.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;

class SlidingWindowRateLimiterTest {

    /** A clock the test can move forward. */
    private static final class MovableClock extends Clock {
        private Instant now = Instant.parse("2026-12-26T10:00:00Z");

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    private final MovableClock clock = new MovableClock();
    private final SlidingWindowRateLimiter limiter = new SlidingWindowRateLimiter(clock);
    private static final Duration MINUTE = Duration.ofMinutes(1);

    @Test
    void allowsUpToTheLimitThenRefusesWithTheTimeUntilTheOldestHitLeaves() {
        for (int hit = 0; hit < 3; hit++) {
            assertThat(limiter.tryAcquire("login:1.2.3.4", 3, MINUTE).allowed()).isTrue();
            clock.advance(Duration.ofSeconds(10));
        }

        SlidingWindowRateLimiter.Decision refused = limiter.tryAcquire("login:1.2.3.4", 3, MINUTE);

        assertThat(refused.allowed()).isFalse();
        assertThat(refused.retryAfter()).isEqualTo(Duration.ofSeconds(30));
    }

    @Test
    void theWindowSlidesSoHitsAreAllowedAgainOnceTheOldOnesExpire() {
        for (int hit = 0; hit < 3; hit++) {
            limiter.tryAcquire("k", 3, MINUTE);
        }
        assertThat(limiter.tryAcquire("k", 3, MINUTE).allowed()).isFalse();

        clock.advance(MINUTE);

        assertThat(limiter.tryAcquire("k", 3, MINUTE).allowed()).isTrue();
    }

    @Test
    void refusedHitsDoNotExtendTheBlock() {
        for (int hit = 0; hit < 2; hit++) {
            limiter.tryAcquire("k", 2, MINUTE);
        }
        for (int refused = 0; refused < 20; refused++) {
            clock.advance(Duration.ofSeconds(1));
            assertThat(limiter.tryAcquire("k", 2, MINUTE).allowed()).isFalse();
        }

        clock.advance(Duration.ofSeconds(40));

        assertThat(limiter.tryAcquire("k", 2, MINUTE).allowed()).isTrue();
    }

    @Test
    void keysAreIndependent() {
        limiter.tryAcquire("a", 1, MINUTE);

        assertThat(limiter.tryAcquire("a", 1, MINUTE).allowed()).isFalse();
        assertThat(limiter.tryAcquire("b", 1, MINUTE).allowed()).isTrue();
    }

    @Test
    void aLimitOfZeroRefusesEverythingAndRetryAfterIsAtLeastOneSecond() {
        SlidingWindowRateLimiter.Decision refused = limiter.tryAcquire("k", 0, Duration.ofMillis(300));

        assertThat(refused.allowed()).isFalse();
        assertThat(refused.retryAfter()).isEqualTo(Duration.ofSeconds(1));
    }

    @Test
    void memoryIsBoundedByDroppingTheLeastRecentlyUsedKeys() {
        for (int key = 0; key <= SlidingWindowRateLimiter.MAX_KEYS; key++) {
            limiter.tryAcquire("key-" + key, 1, MINUTE);
        }

        assertThat(limiter.tryAcquire("key-0", 1, MINUTE).allowed()).as("evicted, so its history is forgotten").isTrue();
        assertThat(limiter.tryAcquire("key-" + SlidingWindowRateLimiter.MAX_KEYS, 1, MINUTE).allowed()).isFalse();
    }
}
