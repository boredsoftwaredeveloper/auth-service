package dev.bored.auth.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Asks for a password reset link. The answer never depends on whether the address has an account.
 *
 * @param email the address the account was registered with
 * @author Bored Software Developer
 * @since 2026-12-25
 */
public record ForgotPasswordRequest(@NotBlank @Email @Size(max = 320) String email) {
}
