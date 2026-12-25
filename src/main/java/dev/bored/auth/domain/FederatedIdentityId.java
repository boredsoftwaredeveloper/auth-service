package dev.bored.auth.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import lombok.AllArgsConstructor;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.io.Serializable;

/**
 * Primary key of {@link FederatedIdentity}: the provider and the id that provider uses for the person.
 *
 * @author Bored Software Developer
 * @since 2026-12-25
 */
@Embeddable
@Getter
@NoArgsConstructor
@AllArgsConstructor
@EqualsAndHashCode
public class FederatedIdentityId implements Serializable {

    @Column(nullable = false, length = 16)
    private String provider;

    @Column(nullable = false, length = 255)
    private String subject;
}
