package dev.bored.auth.service;

import dev.bored.auth.config.AuthProperties;
import dev.bored.auth.repository.ConsumedRefreshTokenRepository;
import dev.bored.auth.repository.RevokedSessionRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Instant;

/**
 * Hourly housekeeping for the token bookkeeping tables: consumed refresh-token hashes older than a refresh token can
 * live, and denylist entries whose access tokens have expired anyway.
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class TokenBookkeepingCleanup {

    private final ConsumedRefreshTokenRepository consumed;
    private final RevokedSessionRepository revoked;
    private final AuthProperties properties;
    private final Clock clock;

    @Scheduled(fixedDelayString = "PT1H", initialDelayString = "PT10M")
    public void purge() {
        Instant now = clock.instant();
        consumed.deleteByConsumedAtBefore(now.minus(properties.tokens().refreshTokenLifetime()));
        revoked.deleteByExpiresAtBefore(now);
        log.debug("Token bookkeeping purged");
    }
}
