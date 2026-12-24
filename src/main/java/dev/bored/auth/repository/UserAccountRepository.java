package dev.bored.auth.repository;

import dev.bored.auth.domain.UserAccount;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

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

    Optional<UserAccount> findByEmail(String email);

    boolean existsByEmail(String email);

    /**
     * Counts a wrong password and, on reaching {@code maxAttempts}, locks the account until {@code lockUntil} and
     * resets the counter. One statement, so parallel attempts cannot lose an increment.
     *
     * @return the number of accounts updated (0 when the email is unknown)
     */
    @Modifying
    @Transactional
    @Query("""
            update UserAccount a
               set a.failedLoginCount = case when a.failedLoginCount + 1 >= :maxAttempts then 0 else a.failedLoginCount + 1 end,
                   a.lockedUntil = case when a.failedLoginCount + 1 >= :maxAttempts then :lockUntil else a.lockedUntil end
             where a.email = :email""")
    int recordFailedLogin(@Param("email") String email, @Param("maxAttempts") int maxAttempts,
                          @Param("lockUntil") Instant lockUntil);

    /** Clears the failure counter and any lock, and stamps the login time. */
    @Modifying
    @Transactional
    @Query("update UserAccount a set a.failedLoginCount = 0, a.lockedUntil = null, a.lastLoginAt = :now where a.id = :id")
    int recordSuccessfulLogin(@Param("id") UUID id, @Param("now") Instant now);
}
