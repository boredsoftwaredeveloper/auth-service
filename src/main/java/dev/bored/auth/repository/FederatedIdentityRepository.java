package dev.bored.auth.repository;

import dev.bored.auth.domain.FederatedIdentity;
import dev.bored.auth.domain.FederatedIdentityId;
import org.springframework.data.jpa.repository.JpaRepository;

/**
 * Persistence for {@link FederatedIdentity}. Lookups are always by the full key (provider and subject).
 *
 * @author Bored Software Developer
 * @since 2026-12-25
 */
public interface FederatedIdentityRepository extends JpaRepository<FederatedIdentity, FederatedIdentityId> {
}
