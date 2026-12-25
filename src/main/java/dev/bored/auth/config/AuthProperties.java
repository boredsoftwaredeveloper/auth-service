package dev.bored.auth.config;

import dev.bored.common.util.StringUtils;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

/**
 * Deployment-specific settings. Everything that differs per environment or domain comes from here so a domain
 * change (for example the move to {@code .online}) is configuration only.
 *
 * @param issuer         public base URL of this service; the {@code iss} claim and OIDC discovery use it
 * @param frontendUrl    base URL of the Angular app, which hosts the login screen
 * @param gatewayBaseUrl base URL of the api-gateway, which is the OAuth2 client (BFF)
 * @param csrfCookieName name of the CSRF cookie; keep the {@code __Host-} prefix everywhere except plain-http local runs
 * @param client         the registered {@code bored-web} client
 * @param keys           token signing keys
 * @param accounts       login lockout and email-token policy
 * @param rateLimit      per-caller request limits on the sign-in, sign-up and verification endpoints
 * @param tokens         refresh-token reuse detection and session revocation timing
 * @param mail           outgoing email settings
 * @param social         Google and GitHub sign-in; a provider is switched on only when both its client id and secret are set
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Validated
@ConfigurationProperties(prefix = "bored.auth")
public record AuthProperties(
        @NotBlank String issuer,
        @NotBlank String frontendUrl,
        @NotBlank String gatewayBaseUrl,
        @NotBlank @DefaultValue("__Host-XSRF-TOKEN") String csrfCookieName,
        @Valid @NotNull Client client,
        @Valid @NotNull Keys keys,
        @DefaultValue Accounts accounts,
        @DefaultValue RateLimit rateLimit,
        @DefaultValue Tokens tokens,
        @DefaultValue Mail mail,
        @DefaultValue Social social) {

    /**
     * @param id     OAuth2 client id
     * @param secret plain client secret; only ever stored hashed
     */
    public record Client(@NotBlank String id, @NotBlank String secret) {
    }

    /**
     * @param current  PKCS#8 PEM of the EC P-256 key that signs new tokens
     * @param previous optional PEM of the key being rotated out; still published so live tokens keep verifying
     */
    public record Keys(@NotBlank String current, String previous) {
    }

    /**
     * @param maxFailedLogins          wrong passwords before the account is locked
     * @param lockDuration             how long a lock lasts
     * @param verificationTtl          how long an email verification link stays valid
     * @param verificationEmailsPerHour verification emails one account can be sent per hour (counted per instance)
     * @param resetTtl                 how long a password reset link stays valid
     * @param resetEmailsPerHour       password reset emails one account can be sent per hour (counted per instance)
     */
    public record Accounts(@DefaultValue("5") int maxFailedLogins,
                           @DefaultValue("15m") Duration lockDuration,
                           @DefaultValue("24h") Duration verificationTtl,
                           @DefaultValue("3") int verificationEmailsPerHour,
                           @DefaultValue("24h") Duration resetTtl,
                           @DefaultValue("3") int resetEmailsPerHour) {
    }

    /**
     * @param trustedProxyHops address entries to count from the right of {@code X-Forwarded-For}: 1 behind Cloud Run
     * @param loginPerMinute   sign-in form posts per caller per minute
     * @param registerPerHour  sign-ups per caller per hour
     * @param resendPerHour    verification resends per caller per hour
     * @param verifyPerHour    verification attempts per caller per hour
     * @param socialPerMinute  starts of a Google or GitHub sign-in per caller per minute
     * @param forgotPerHour    password reset requests per caller per hour
     * @param resetPerHour     password reset attempts (a new password with a link) per caller per hour
     */
    public record RateLimit(@DefaultValue("1") int trustedProxyHops,
                            @DefaultValue("10") int loginPerMinute,
                            @DefaultValue("5") int registerPerHour,
                            @DefaultValue("5") int resendPerHour,
                            @DefaultValue("30") int verifyPerHour,
                            @DefaultValue("20") int socialPerMinute,
                            @DefaultValue("5") int forgotPerHour,
                            @DefaultValue("30") int resetPerHour) {
    }

    /**
     * @param refreshGrace         how long after a refresh token was rotated out a second use is treated as a harmless
     *                             race (two requests refreshing at once) instead of theft
     * @param refreshTokenLifetime how long consumed refresh-token hashes are kept (the refresh-token lifetime)
     * @param revokedSessionTtl    how long a revoked session stays on the denylist: the access-token lifetime plus a
     *                             little clock skew
     */
    public record Tokens(@DefaultValue("10s") Duration refreshGrace,
                         @DefaultValue("31d") Duration refreshTokenLifetime,
                         @DefaultValue("16m") Duration revokedSessionTtl) {
    }

    /**
     * @param enabled  send real email (Brevo SMTP); when false the link is only logged
     * @param from     sender address; must belong to a domain authenticated in Brevo
     * @param fromName sender display name
     */
    public record Mail(@DefaultValue("false") boolean enabled,
                       @DefaultValue("no-reply@boredsoftwaredeveloper.xyz") String from,
                       @DefaultValue("Bored Software Developer") String fromName) {
    }

    /**
     * @param google Google sign-in
     * @param github GitHub sign-in
     */
    public record Social(@DefaultValue Provider google, @DefaultValue Provider github) {
    }

    /**
     * @param clientId     the OAuth client id from the provider's console; public, so it is not a secret
     * @param clientSecret the OAuth client secret; only ever read from the environment
     */
    public record Provider(String clientId, String clientSecret) {

        /** A provider is switched on only when it has both halves of its credentials. */
        public boolean configured() {
            return StringUtils.isNotBlank(clientId) && StringUtils.isNotBlank(clientSecret);
        }
    }
}
