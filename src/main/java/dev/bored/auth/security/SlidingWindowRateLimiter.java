package dev.bored.auth.security;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * In-memory sliding-window limiter, one window per key. State is per instance (Cloud Run runs at most a couple of
 * instances), which is enough to blunt password guessing and mail bombing without a shared store. Memory is bounded:
 * the least recently used keys are dropped once {@value #MAX_KEYS} are tracked.
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
@Component
@RequiredArgsConstructor
public class SlidingWindowRateLimiter {

    static final int MAX_KEYS = 10_000;

    private final Clock clock;

    private final Map<String, Deque<Instant>> hits = new LinkedHashMap<>(256, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Deque<Instant>> eldest) {
            return size() > MAX_KEYS;
        }
    };

    /**
     * Records a hit for {@code key} unless it already has {@code limit} hits inside the last {@code window}.
     *
     * @return whether the hit is allowed and, when it is not, how long until the oldest hit leaves the window
     */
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

    /**
     * @param allowed    whether the request may proceed
     * @param retryAfter how long to wait before trying again; zero when allowed
     */
    public record Decision(boolean allowed, Duration retryAfter) {
    }
}
