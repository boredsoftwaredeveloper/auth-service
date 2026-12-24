package dev.bored.auth.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;
import java.util.UUID;

/**
 * The password hash of a {@link UserAccount}, kept apart so it is never loaded with the account itself.
 * The hash carries its algorithm prefix (e.g. {@code {argon2@SpringSecurity_v5_8}} or {@code {bcrypt}}).
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Entity
@Table(name = "credential")
@Getter
@Setter
@NoArgsConstructor
public class Credential {

    @Id
    @Column(name = "user_id")
    private UUID userId;

    @Column(nullable = false)
    private String passwordHash;

    @Column(nullable = false)
    private Instant updatedAt = Instant.now();

    public Credential(UUID userId, String passwordHash) {
        this.userId = userId;
        this.passwordHash = passwordHash;
    }

    @PreUpdate
    void touch() {
        updatedAt = Instant.now();
    }
}
