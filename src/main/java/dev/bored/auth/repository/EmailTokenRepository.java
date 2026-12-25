package dev.bored.auth.repository;

import dev.bored.auth.domain.EmailToken;
import dev.bored.auth.domain.EmailTokenPurpose;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;
import java.util.UUID;

/**
 * Persistence for {@link EmailToken}; lookups are by the SHA-256 of the raw token.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
public interface EmailTokenRepository extends JpaRepository<EmailToken, UUID> {

    Optional<EmailToken> findByTokenHash(String tokenHash);

    /** Row-locking lookup for redeeming a link, so two requests with the same link cannot both succeed. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<EmailToken> findWithLockByTokenHash(String tokenHash);

    /** Drops the user's unused tokens of a purpose, so only the newest link works. */
    @Transactional
    void deleteByUserIdAndPurposeAndUsedAtIsNull(UUID userId, EmailTokenPurpose purpose);
}
