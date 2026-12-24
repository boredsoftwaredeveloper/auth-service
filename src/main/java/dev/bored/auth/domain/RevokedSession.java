package dev.bored.auth.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;

/**
 * A session whose access tokens are refused until {@code expiresAt}, the moment its last access token would have
 * expired anyway.
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
@Entity
@Table(name = "revoked_session")
@Getter
@Setter
@NoArgsConstructor
public class RevokedSession {

    @Id
    @Column(length = 100)
    private String sid;

    @Column(nullable = false)
    private Instant revokedAt;

    @Column(nullable = false)
    private Instant expiresAt;

    public RevokedSession(String sid, Instant revokedAt, Instant expiresAt) {
        this.sid = sid;
        this.revokedAt = revokedAt;
        this.expiresAt = expiresAt;
    }
}
