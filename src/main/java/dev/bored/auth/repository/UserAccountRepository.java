package dev.bored.auth.repository;

import dev.bored.auth.domain.UserAccount;
import org.springframework.data.jpa.repository.JpaRepository;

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
}
