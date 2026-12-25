package dev.bored.auth.service;

/**
 * Published when a password has just been changed by a reset, so the owner of the address hears about it even if
 * someone else did it.
 *
 * @param email the recipient
 * @author Bored Software Developer
 * @since 2026-12-25
 */
public record PasswordChangedEmailRequested(String email) {
}
