package dev.bored.auth.service;

import dev.bored.auth.security.RateLimiter;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.UUID;

/**
 * Caps the follow-up emails of one kind that a single account can be sent per hour, so nobody can mail-bomb an address
 * or burn the daily mail quota. Counted per instance, and keyed by account id so no address is held in memory.
 *
 * @author Bored Software Developer
 * @since 2026-12-25
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AccountMailLimiter {

    private final RateLimiter rateLimiter;

    /**
     * @param kind      what the email is for ({@code verification}, {@code reset}); each kind has its own budget
     * @param accountId the account the email goes to
     * @param perHour   how many of this kind one account may be sent per hour
     * @return whether one more may be sent now
     */
    public boolean tryAcquire(String kind, UUID accountId, int perHour) {
        boolean allowed = rateLimiter.tryAcquire(kind + "-mail:" + accountId, perHour, Duration.ofHours(1)).allowed();
        if (!allowed) {
            log.warn("The {} email limit was reached for account {}", kind, accountId);
        }
        return allowed;
    }
}
