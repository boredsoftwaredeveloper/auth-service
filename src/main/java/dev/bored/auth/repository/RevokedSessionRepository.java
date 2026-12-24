package dev.bored.auth.repository;

import dev.bored.auth.domain.RevokedSession;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;

/**
 * Persistence for {@link RevokedSession}.
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
public interface RevokedSessionRepository extends JpaRepository<RevokedSession, String> {

    /** Sessions still within the lifetime of their access tokens. */
    List<RevokedSession> findByExpiresAtAfter(Instant now);

    @Transactional
    void deleteByExpiresAtBefore(Instant cutoff);
}
