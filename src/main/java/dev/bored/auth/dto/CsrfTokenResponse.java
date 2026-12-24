package dev.bored.auth.dto;

/**
 * What the Angular app needs to pass the CSRF check: the token value and the names under which to send it. The
 * matching cookie is set (host-only, HttpOnly) on the same response, so this is not a secret to anyone who does not
 * already hold that cookie.
 *
 * @param headerName    request header that carries the token for JSON calls
 * @param parameterName form field that carries the token for the native login form
 * @param token         the token value
 * @author Bored Software Developer
 * @since 2026-12-26
 */
public record CsrfTokenResponse(String headerName, String parameterName, String token) {
}
