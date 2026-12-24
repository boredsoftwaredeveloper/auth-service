package dev.bored.auth.domain;

/**
 * Roles carried in the access token {@code roles} claim (without the {@code ROLE_} prefix).
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
public enum Role {
    USER,
    OWNER,
    MODERATOR
}
