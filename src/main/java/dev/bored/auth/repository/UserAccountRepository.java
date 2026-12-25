package dev.bored.auth.repository;

import dev.bored.auth.domain.UserAccount;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/**
 * Persistence for {@link UserAccount}. Emails are stored lower-cased, so lookups use the normalised value.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
public interface UserAccountRepository extends JpaRepository<UserAccount, UUID> {

    /** Just the one column the sign-in session check needs, without loading the account and its roles. */
    interface PasswordEpoch {
        Instant getPasswordChangedAt();
    }

    Optional<PasswordEpoch> findPasswordEpochById(UUID id);

    /** Roles are loaded in the same query: they are always needed with the account and a second read is a round trip. */
    @EntityGraph(attributePaths = "roles")
    Optional<UserAccount> findByEmail(String email);

    /** Row-locking lookups for the sign-in counters, so parallel attempts are applied one after the other. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<UserAccount> findWithLockByEmail(String email);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<UserAccount> findWithLockById(UUID id);
}
