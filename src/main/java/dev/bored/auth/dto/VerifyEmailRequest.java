package dev.bored.auth.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * @param token the raw token from the verification link
 * @author Bored Software Developer
 * @since 2026-12-24
 */
public record VerifyEmailRequest(@NotBlank @Size(max = 100) String token) {
}
