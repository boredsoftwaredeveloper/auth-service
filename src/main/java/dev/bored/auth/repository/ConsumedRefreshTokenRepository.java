package dev.bored.auth.repository;

import dev.bored.auth.domain.ConsumedRefreshToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

/**
 * Persistence for {@link ConsumedRefreshToken}; lookups are by the SHA-256 of the refresh token.
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
public interface ConsumedRefreshTokenRepository extends JpaRepository<ConsumedRefreshToken, String> {

    /** Drops entries older than the refresh-token lifetime: a token that old is expired and can no longer be replayed. */
    @Transactional
    void deleteByConsumedAtBefore(Instant cutoff);
}
