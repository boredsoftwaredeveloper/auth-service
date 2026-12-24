package dev.bored.auth.repository;

import dev.bored.auth.domain.EmailToken;
import dev.bored.auth.domain.EmailTokenPurpose;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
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

    /** Drops the user's unused tokens of a purpose, so only the newest link works. */
    @Modifying
    @Transactional
    @Query("delete from EmailToken t where t.userId = :userId and t.purpose = :purpose and t.usedAt is null")
    int deleteUnused(@Param("userId") UUID userId, @Param("purpose") EmailTokenPurpose purpose);
}
