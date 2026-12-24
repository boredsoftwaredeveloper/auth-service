package dev.bored.auth.security;

import lombok.RequiredArgsConstructor;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.UUID;

/**
 * Sliding-window limiter whose counts live in Redis, so every Cloud Run instance sees the same numbers. One Lua
 * script does the whole check atomically (drop expired hits, count, record this one, refresh the expiry), which is a
 * single round trip per call. Time comes from the caller, so instance clocks only need to agree to within the window.
 * <p>
 * The part of the key after the first colon is the caller (an address or an account id); it is hashed so no raw
 * address is stored. Failures are not handled here: {@link TieredRateLimiter} decides what to do when Redis is
 * slow or down.
 * </p>
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
@RequiredArgsConstructor
public class RedisRateLimiter implements RateLimiter {

    private static final String KEY_PREFIX = "rl:";
    private static final int HASH_CHARS = 32;

    // KEYS[1] sorted set of hit times; ARGV = now (ms), window (ms), limit, unique member for this hit.
    // Returns {1, 0} when allowed, {0, millisUntilTheOldestHitLeaves} when not.
    private static final String SCRIPT = """
            local key = KEYS[1]
            local now = tonumber(ARGV[1])
            local window = tonumber(ARGV[2])
            local limit = tonumber(ARGV[3])
            redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
            if redis.call('ZCARD', key) >= limit then
              local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
              local wait = window
              if oldest[2] then wait = tonumber(oldest[2]) + window - now end
              return {0, wait}
            end
            redis.call('ZADD', key, now, ARGV[4])
            redis.call('PEXPIRE', key, window)
            return {1, 0}
            """;

    @SuppressWarnings({"rawtypes", "unchecked"})
    private static final DefaultRedisScript<List> REDIS_SCRIPT = new DefaultRedisScript<>(SCRIPT, List.class);

    private final StringRedisTemplate redis;
    private final Clock clock;

    @Override
    public Decision tryAcquire(String key, int limit, Duration window) {
        List<?> result = redis.execute(REDIS_SCRIPT, List.of(redisKey(key)), String.valueOf(clock.millis()),
                String.valueOf(window.toMillis()), String.valueOf(limit), UUID.randomUUID().toString());
        if (result == null || result.size() != 2) {
            throw new IllegalStateException("Unexpected rate limit script result");
        }
        if (((Number) result.get(0)).longValue() == 1L) {
            return new Decision(true, Duration.ZERO);
        }
        Duration wait = Duration.ofMillis(((Number) result.get(1)).longValue());
        return new Decision(false, wait.compareTo(Duration.ofSeconds(1)) < 0 ? Duration.ofSeconds(1) : wait);
    }

    static String redisKey(String key) {
        int separator = key.indexOf(':');
        if (separator < 0) {
            return KEY_PREFIX + Tokens.sha256Hex(key).substring(0, HASH_CHARS);
        }
        return KEY_PREFIX + key.substring(0, separator) + ":" + Tokens.sha256Hex(key.substring(separator + 1)).substring(0, HASH_CHARS);
    }
}
