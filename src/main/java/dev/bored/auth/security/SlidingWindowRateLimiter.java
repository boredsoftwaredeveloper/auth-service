package dev.bored.auth.security;

import lombok.RequiredArgsConstructor;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * In-memory sliding-window limiter, one window per key. State is per instance, so on its own it is only as strict
 * as one instance; {@link TieredRateLimiter} puts a shared store behind it. Memory is bounded: the least recently
 * used keys are dropped once {@value #MAX_KEYS} are tracked.
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
@RequiredArgsConstructor
public class SlidingWindowRateLimiter implements RateLimiter {

    static final int MAX_KEYS = 10_000;

    private final Clock clock;

    private final Map<String, Deque<Instant>> hits = new LinkedHashMap<>(256, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Deque<Instant>> eldest) {
            return size() > MAX_KEYS;
        }
    };

    @Override
    public synchronized Decision tryAcquire(String key, int limit, Duration window) {
        Instant now = clock.instant();
        Deque<Instant> times = hits.computeIfAbsent(key, ignored -> new ArrayDeque<>());
        Instant cutoff = now.minus(window);
        while (!times.isEmpty() && !times.peekFirst().isAfter(cutoff)) {
            times.pollFirst();
        }
        if (times.size() >= limit) {
            Duration wait = times.isEmpty() ? window : Duration.between(now, times.peekFirst().plus(window));
            return new Decision(false, wait.compareTo(Duration.ofSeconds(1)) < 0 ? Duration.ofSeconds(1) : wait);
        }
        times.addLast(now);
        return new Decision(true, Duration.ZERO);
    }
}
