package dev.bored.auth.security;

import static org.assertj.core.api.Assertions.assertThat;

import dev.bored.auth.support.MovableClock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class TieredRateLimiterTest {

    private static final Duration MINUTE = Duration.ofMinutes(1);

    /** Stands in for Redis: counts calls and can be told to fail or to refuse. */
    private static final class FakeShared implements RateLimiter {
        final List<String> calls = new ArrayList<>();
        boolean fail;
        boolean refuse;

        @Override
        public Decision tryAcquire(String key, int limit, Duration window) {
            calls.add(key);
            if (fail) {
                throw new IllegalStateException("redis down");
            }
            return refuse ? new Decision(false, Duration.ofSeconds(42)) : new Decision(true, Duration.ZERO);
        }
    }

    private final MovableClock clock = new MovableClock();
    private final FakeShared shared = new FakeShared();
    private final TieredRateLimiter limiter = new TieredRateLimiter(new SlidingWindowRateLimiter(clock), shared, clock);

    @Test
    void anAllowedHitConsultsTheSharedStoreAndItsAnswerWins() {
        assertThat(limiter.tryAcquire("k", 3, MINUTE).allowed()).isTrue();

        shared.refuse = true;
        RateLimiter.Decision refused = limiter.tryAcquire("k", 3, MINUTE);

        assertThat(refused.allowed()).isFalse();
        assertThat(refused.retryAfter()).isEqualTo(Duration.ofSeconds(42));
        assertThat(shared.calls).hasSize(2);
    }

    @Test
    void whenTheLocalCountIsExhaustedTheSharedStoreIsNotCalledAtAll() {
        for (int hit = 0; hit < 3; hit++) {
            limiter.tryAcquire("k", 3, MINUTE);
        }
        shared.calls.clear();

        assertThat(limiter.tryAcquire("k", 3, MINUTE).allowed()).isFalse();

        assertThat(shared.calls).isEmpty();
    }

    @Test
    void aSharedStoreFailureFallsBackToTheLocalDecisionNeverToNoLimit() {
        shared.fail = true;

        for (int hit = 0; hit < 3; hit++) {
            assertThat(limiter.tryAcquire("k", 3, MINUTE).allowed()).isTrue();
        }

        assertThat(limiter.tryAcquire("k", 3, MINUTE).allowed()).as("per-instance limit still applies").isFalse();
    }

    @Test
    void afterAFailureTheSharedStoreIsLeftAloneUntilTheBackoffEnds() {
        shared.fail = true;
        limiter.tryAcquire("a", 10, MINUTE);
        limiter.tryAcquire("b", 10, MINUTE);
        limiter.tryAcquire("c", 10, MINUTE);
        assertThat(shared.calls).as("only the first call paid for the failure").hasSize(1);

        shared.fail = false;
        clock.advance(Duration.ofSeconds(TieredRateLimiter.BACKOFF_SECONDS + 1));
        limiter.tryAcquire("d", 10, MINUTE);

        assertThat(shared.calls).hasSize(2);
    }

    @Test
    void theHitIsStillCountedLocallyWhileTheSharedStoreIsBackedOff() {
        shared.fail = true;
        limiter.tryAcquire("k", 2, MINUTE);
        limiter.tryAcquire("k", 2, MINUTE);

        assertThat(limiter.tryAcquire("k", 2, MINUTE).allowed()).isFalse();
    }
}
