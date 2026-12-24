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
 * A refresh token that has been rotated out. Only its SHA-256 is kept, so a database read cannot be replayed.
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
@Entity
@Table(name = "consumed_refresh_token")
@Getter
@Setter
@NoArgsConstructor
public class ConsumedRefreshToken {

    @Id
    @Column(length = 64)
    private String tokenHash;

    @Column(nullable = false, length = 100)
    private String authorizationId;

    @Column(nullable = false)
    private Instant consumedAt;

    public ConsumedRefreshToken(String tokenHash, String authorizationId, Instant consumedAt) {
        this.tokenHash = tokenHash;
        this.authorizationId = authorizationId;
        this.consumedAt = consumedAt;
    }
}
