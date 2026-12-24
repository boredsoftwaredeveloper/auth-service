package dev.bored.auth.security;

import static org.assertj.core.api.Assertions.assertThat;

import dev.bored.auth.support.MovableClock;
import java.time.Duration;
import java.util.Set;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.utility.DockerImageName;

/**
 * Runs the real Lua script against a real Redis. The point of the shared store is that several Cloud Run instances
 * see one count, so two limiter objects over the same Redis stand in for two instances.
 */
class RedisRateLimiterIT {

    private static final Duration MINUTE = Duration.ofMinutes(1);

    private static final GenericContainer<?> REDIS =
            new GenericContainer<>(DockerImageName.parse("redis:7-alpine")).withExposedPorts(6379);

    private static LettuceConnectionFactory connectionFactory;
    private static StringRedisTemplate template;

    private final MovableClock clock = new MovableClock();
    private final RedisRateLimiter instanceA = new RedisRateLimiter(template, clock);
    private final RedisRateLimiter instanceB = new RedisRateLimiter(template, clock);

    @BeforeAll
    static void connect() {
        REDIS.start();
        connectionFactory = new LettuceConnectionFactory(new RedisStandaloneConfiguration(REDIS.getHost(), REDIS.getMappedPort(6379)));
        connectionFactory.afterPropertiesSet();
        template = new StringRedisTemplate(connectionFactory);
        template.afterPropertiesSet();
    }

    @AfterAll
    static void disconnect() {
        connectionFactory.destroy();
        REDIS.stop();
    }

    private static String unique(String prefix) {
        return prefix + ":" + java.util.UUID.randomUUID();
    }

    @Test
    void allowsUpToTheLimitThenRefusesWithTheTimeUntilTheOldestHitLeaves() {
        String key = unique("login");
        for (int hit = 0; hit < 3; hit++) {
            assertThat(instanceA.tryAcquire(key, 3, MINUTE).allowed()).isTrue();
            clock.advance(Duration.ofSeconds(10));
        }

        RateLimiter.Decision refused = instanceA.tryAcquire(key, 3, MINUTE);

        assertThat(refused.allowed()).isFalse();
        assertThat(refused.retryAfter()).isEqualTo(Duration.ofSeconds(30));
    }

    @Test
    void twoInstancesShareOneCount() {
        String key = unique("login");
        assertThat(instanceA.tryAcquire(key, 2, MINUTE).allowed()).isTrue();
        assertThat(instanceB.tryAcquire(key, 2, MINUTE).allowed()).isTrue();

        assertThat(instanceA.tryAcquire(key, 2, MINUTE).allowed()).as("A sees B's hit").isFalse();
        assertThat(instanceB.tryAcquire(key, 2, MINUTE).allowed()).as("B sees A's hit").isFalse();
    }

    @Test
    void theWindowSlidesSoHitsAreAllowedAgainOnceTheOldOnesLeave() {
        String key = unique("resend");
        instanceA.tryAcquire(key, 1, MINUTE);
        assertThat(instanceB.tryAcquire(key, 1, MINUTE).allowed()).isFalse();

        clock.advance(MINUTE.plusSeconds(1));

        assertThat(instanceB.tryAcquire(key, 1, MINUTE).allowed()).isTrue();
    }

    @Test
    void keysAreIndependentAndRefusedHitsDoNotExtendTheBlock() {
        String a = unique("login");
        String b = unique("login");
        instanceA.tryAcquire(a, 1, MINUTE);
        for (int refused = 0; refused < 5; refused++) {
            clock.advance(Duration.ofSeconds(1));
            assertThat(instanceA.tryAcquire(a, 1, MINUTE).allowed()).isFalse();
        }

        assertThat(instanceA.tryAcquire(b, 1, MINUTE).allowed()).isTrue();
        clock.advance(Duration.ofSeconds(56));
        assertThat(instanceA.tryAcquire(a, 1, MINUTE).allowed()).as("61s after the only recorded hit").isTrue();
    }

    @Test
    void noRawCallerIdentifierIsStoredInRedis() {
        String address = "198.51.100.77";
        instanceA.tryAcquire("login:" + address, 5, MINUTE);

        Set<String> keys = template.keys("rl:login:*");

        assertThat(keys).isNotEmpty().noneMatch(key -> key.contains(address));
        assertThat(RedisRateLimiter.redisKey("login:" + address)).startsWith("rl:login:").doesNotContain(address);
    }

    @Test
    void eachKeyExpiresOnItsOwnSoNothingAccumulates() {
        String key = unique("verify");
        instanceA.tryAcquire(key, 5, MINUTE);

        Long ttlMillis = template.getExpire(RedisRateLimiter.redisKey(key), java.util.concurrent.TimeUnit.MILLISECONDS);

        assertThat(ttlMillis).isPositive().isLessThanOrEqualTo(MINUTE.toMillis());
    }
}
