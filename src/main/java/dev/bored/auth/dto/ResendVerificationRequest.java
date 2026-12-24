package dev.bored.auth.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * @param email the address to send a new verification link to
 * @author Bored Software Developer
 * @since 2026-12-24
 */
public record ResendVerificationRequest(@NotBlank @Email @Size(max = 320) String email) {
}
