package dev.bored.auth.domain;

import jakarta.persistence.Column;
import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.PostLoad;
import jakarta.persistence.PostPersist;
import jakarta.persistence.Table;
import jakarta.persistence.Transient;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.springframework.data.domain.Persistable;

import java.time.Instant;
import java.util.UUID;

/**
 * A provider's identity for a {@link UserAccount}: "Google says this subject is that person". The key is assigned,
 * not generated, so the entity says it is new itself; otherwise every first link would cost a lookup round trip.
 *
 * @author Bored Software Developer
 * @since 2026-12-25
 */
@Entity
@Table(name = "federated_identity")
@Getter
@NoArgsConstructor
public class FederatedIdentity implements Persistable<FederatedIdentityId> {

    @EmbeddedId
    private FederatedIdentityId id;

    @Column(name = "user_id", nullable = false)
    private UUID userId;

    /** The verified address the provider reported when the identity was linked. */
    @Column(nullable = false, length = 320)
    private String email;

    @Column(nullable = false, updatable = false)
    private Instant createdAt;

    @Transient
    private boolean fresh;

    public FederatedIdentity(FederatedIdentityId id, UUID userId, String email, Instant createdAt) {
        this.id = id;
        this.userId = userId;
        this.email = email;
        this.createdAt = createdAt;
        this.fresh = true;
    }

    @Override
    public boolean isNew() {
        return fresh;
    }

    @PostPersist
    @PostLoad
    void markStored() {
        fresh = false;
    }
}
