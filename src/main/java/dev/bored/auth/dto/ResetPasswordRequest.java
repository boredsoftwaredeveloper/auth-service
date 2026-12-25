package dev.bored.auth.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Sets a new password with the link from the reset email. The password length floor is enforced by
 * {@code PasswordPolicy} so the message stays in one place.
 *
 * @param token    the raw token from the link
 * @param password the new password
 * @author Bored Software Developer
 * @since 2026-12-25
 */
public record ResetPasswordRequest(
        @NotBlank @Size(max = 100) String token,
        @NotBlank @Size(max = 128) String password) {

    /** Keeps the token and the password out of logs if a request object is ever printed. */
    @Override
    public String toString() {
        return "ResetPasswordRequest[token=<redacted>, password=<redacted>]";
    }
}
