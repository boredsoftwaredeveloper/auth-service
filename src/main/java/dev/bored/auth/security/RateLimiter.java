package dev.bored.auth.security;

import java.time.Duration;

/**
 * Counts hits per key inside a sliding window. Implementations decide where the counts live: in this instance's
 * memory ({@link SlidingWindowRateLimiter}), in a shared store ({@link RedisRateLimiter}), or both
 * ({@link TieredRateLimiter}).
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
public interface RateLimiter {

    /**
     * Records a hit for {@code key} unless it already has {@code limit} hits inside the last {@code window}.
     *
     * @return whether the hit is allowed and, when it is not, how long until the oldest hit leaves the window
     */
    Decision tryAcquire(String key, int limit, Duration window);

    /**
     * @param allowed    whether the request may proceed
     * @param retryAfter how long to wait before trying again; zero when allowed
     */
    record Decision(boolean allowed, Duration retryAfter) {
    }
}
