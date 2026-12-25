package dev.bored.auth.domain;

import jakarta.persistence.CollectionTable;
import jakarta.persistence.Column;
import jakarta.persistence.ElementCollection;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;
import java.util.EnumSet;
import java.util.Set;
import java.util.UUID;

/**
 * A person who can sign in. The {@code id} is the immutable {@code sub} claim of every token issued for them.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Entity
@Table(name = "user_account")
@Getter
@Setter
@NoArgsConstructor
public class UserAccount {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    /** Always stored lower-cased; see {@code V1__iam_schema.sql}. */
    @Column(nullable = false, unique = true, length = 320)
    private String email;

    private Instant emailVerifiedAt;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private AccountStatus status = AccountStatus.ACTIVE;

    @Column(nullable = false)
    private int failedLoginCount;

    private Instant lockedUntil;

    @Column(nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(nullable = false)
    private Instant updatedAt = createdAt;

    private Instant lastLoginAt;

    /** When the password last changed through a reset; sign-in sessions that began before it are ended. Null until then. */
    private Instant passwordChangedAt;
    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "user_role", joinColumns = @JoinColumn(name = "user_id"))
    @Column(name = "role", nullable = false, length = 32)
    @Enumerated(EnumType.STRING)
    private Set<Role> roles = EnumSet.noneOf(Role.class);

    public UserAccount(String email, Set<Role> roles) {
        this.email = email;
        this.roles = EnumSet.copyOf(roles);
    }

    @PreUpdate
    void touch() {
        updatedAt = Instant.now();
    }

    /**
     * Counts a wrong password; on reaching {@code maxAttempts} the account is locked until {@code lockUntil} and
     * the counter starts over.
     */
    public void registerFailedLogin(int maxAttempts, Instant lockUntil) {
        failedLoginCount++;
        if (failedLoginCount >= maxAttempts) {
            lockedUntil = lockUntil;
            failedLoginCount = 0;
        }
    }

    /** Clears the failure counter and any lock, and records when the user last signed in. */
    public void registerSuccessfulLogin(Instant now) {
        failedLoginCount = 0;
        lockedUntil = null;
        lastLoginAt = now;
    }

    /**
     * A password reset: whoever forgot the password was locked out by their own wrong guesses, so the counter and any
     * lock go too, and every sign-in session that began earlier stops being trusted.
     */
    public void registerPasswordReset(Instant now) {
        failedLoginCount = 0;
        lockedUntil = null;
        passwordChangedAt = now;
    }
}
