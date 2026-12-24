package dev.bored.auth.security;

import lombok.extern.slf4j.Slf4j;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/**
 * Two-tier limiter: this instance's own counts first, the shared store second.
 * <p>
 * The local tier is safe as a pre-filter: an instance never counts more hits than all instances together, so when
 * the local count says "refuse" the shared count would too. Refusals therefore cost no Redis call, and each
 * instance sends at most {@code limit} calls per key per window to Redis, which keeps a flood from using up the
 * free-tier command quota. If Redis errors or times out, the local decision stands and Redis is left alone for
 * {@value #BACKOFF_SECONDS} seconds so requests do not each wait for a timeout. Limits then fall back to
 * per-instance, never to "no limit".
 * </p>
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
@Slf4j
public class TieredRateLimiter implements RateLimiter {

    static final long BACKOFF_SECONDS = 30;

    private final RateLimiter local;
    private final RateLimiter shared;
    private final Clock clock;

    private volatile Instant sharedUnavailableUntil = Instant.MIN;

    public TieredRateLimiter(RateLimiter local, RateLimiter shared, Clock clock) {
        this.local = local;
        this.shared = shared;
        this.clock = clock;
    }

    @Override
    public Decision tryAcquire(String key, int limit, Duration window) {
        Decision localDecision = local.tryAcquire(key, limit, window);
        if (!localDecision.allowed() || clock.instant().isBefore(sharedUnavailableUntil)) {
            return localDecision;
        }
        try {
            return shared.tryAcquire(key, limit, window);
        } catch (RuntimeException e) {
            sharedUnavailableUntil = clock.instant().plusSeconds(BACKOFF_SECONDS);
            log.warn("Shared rate limiter unavailable ({}); using per-instance limits for {} seconds",
                    e.getClass().getSimpleName(), BACKOFF_SECONDS);
            return localDecision;
        }
    }
}
