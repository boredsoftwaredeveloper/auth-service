package dev.bored.auth.domain;

/**
 * Lifecycle state of a {@link UserAccount}.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
public enum AccountStatus {
    ACTIVE,
    LOCKED,
    DISABLED
}
