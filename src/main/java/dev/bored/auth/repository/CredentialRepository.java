package dev.bored.auth.repository;

import dev.bored.auth.domain.Credential;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.UUID;

/**
 * Persistence for {@link Credential}, keyed by the owning account id.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
public interface CredentialRepository extends JpaRepository<Credential, UUID> {
}
