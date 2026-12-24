package dev.bored.auth.repository;

import dev.bored.auth.domain.UserAccount;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;

import java.util.Optional;
import java.util.UUID;

/**
 * Persistence for {@link UserAccount}. Emails are stored lower-cased, so lookups use the normalised value.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
public interface UserAccountRepository extends JpaRepository<UserAccount, UUID> {

    Optional<UserAccount> findByEmail(String email);

    boolean existsByEmail(String email);

    /** Row-locking lookups for the sign-in counters, so parallel attempts are applied one after the other. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<UserAccount> findWithLockByEmail(String email);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<UserAccount> findWithLockById(UUID id);
}
