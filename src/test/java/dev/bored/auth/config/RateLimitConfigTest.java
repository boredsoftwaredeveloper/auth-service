package dev.bored.auth.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import dev.bored.auth.security.RateLimiter;
import dev.bored.auth.security.SlidingWindowRateLimiter;
import dev.bored.auth.security.TieredRateLimiter;
import java.time.Clock;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.data.redis.core.StringRedisTemplate;

class RateLimitConfigTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(RateLimitConfig.class)
            .withBean(Clock.class, Clock::systemUTC);

    @Test
    void withoutRedisTheLimiterCountsInMemoryOnly() {
        runner.run(context -> assertThat(context.getBean(RateLimiter.class)).isInstanceOf(SlidingWindowRateLimiter.class));
    }

    @Test
    void withRedisConfiguredTheLimiterIsTieredOverTheSharedStore() {
        runner.withBean(StringRedisTemplate.class, () -> mock(StringRedisTemplate.class))
                .run(context -> assertThat(context.getBean(RateLimiter.class)).isInstanceOf(TieredRateLimiter.class));
    }
}
