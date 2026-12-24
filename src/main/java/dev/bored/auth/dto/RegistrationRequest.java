package dev.bored.auth.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Sign-up request. The password length floor is enforced by {@code PasswordPolicy} so the message stays in one place.
 *
 * @param email    the address to register
 * @param password the chosen password
 * @author Bored Software Developer
 * @since 2026-12-24
 */
public record RegistrationRequest(
        @NotBlank @Email @Size(max = 320) String email,
        @NotBlank @Size(max = 128) String password) {

    /** Keeps the password out of logs if a request object is ever printed. */
    @Override
    public String toString() {
        return "RegistrationRequest[email=" + email + ", password=<redacted>]";
    }
}
