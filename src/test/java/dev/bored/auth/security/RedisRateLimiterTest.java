package dev.bored.auth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;

/** The parts of {@link RedisRateLimiter} that do not need a real Redis; the script itself is in RedisRateLimiterIT. */
class RedisRateLimiterTest {

    private final StringRedisTemplate template = mock(StringRedisTemplate.class);
    private final RedisRateLimiter limiter = new RedisRateLimiter(template, Clock.systemUTC());

    private void scriptReturns(Object result) {
        doReturn(result).when(template).execute(any(RedisScript.class), anyList(), any(), any(), any(), any());
    }

    @Test
    void anAllowedAnswerMapsToAnAllowedDecision() {
        scriptReturns(List.of(1L, 0L));

        RateLimiter.Decision decision = limiter.tryAcquire("login:1.2.3.4", 5, Duration.ofMinutes(1));

        assertThat(decision.allowed()).isTrue();
        assertThat(decision.retryAfter()).isZero();
    }

    @Test
    void aRefusalCarriesTheWaitAndIsNeverShorterThanASecond() {
        scriptReturns(List.of(0L, 42_000L));
        assertThat(limiter.tryAcquire("login:1.2.3.4", 5, Duration.ofMinutes(1)).retryAfter()).isEqualTo(Duration.ofSeconds(42));

        scriptReturns(List.of(0L, 120L));
        assertThat(limiter.tryAcquire("login:1.2.3.4", 5, Duration.ofMinutes(1)).retryAfter()).isEqualTo(Duration.ofSeconds(1));
    }

    @Test
    void aMissingOrMalformedScriptResultIsAnErrorSoTheTieredLimiterFallsBack() {
        scriptReturns(null);
        assertThatThrownBy(() -> limiter.tryAcquire("login:1.2.3.4", 5, Duration.ofMinutes(1))).isInstanceOf(IllegalStateException.class);

        scriptReturns(List.of(1L));
        assertThatThrownBy(() -> limiter.tryAcquire("login:1.2.3.4", 5, Duration.ofMinutes(1))).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void keysKeepTheRulePrefixAndHashTheCaller() {
        assertThat(RedisRateLimiter.redisKey("login:1.2.3.4")).matches("rl:login:[0-9a-f]{32}");
        assertThat(RedisRateLimiter.redisKey("verification-mail:abc")).matches("rl:verification-mail:[0-9a-f]{32}");
        assertThat(RedisRateLimiter.redisKey("nocolon")).matches("rl:[0-9a-f]{32}");
        assertThat(RedisRateLimiter.redisKey("login:1.2.3.4")).isEqualTo(RedisRateLimiter.redisKey("login:1.2.3.4"));
        assertThat(RedisRateLimiter.redisKey("login:1.2.3.4")).isNotEqualTo(RedisRateLimiter.redisKey("login:1.2.3.5"));
    }
}
