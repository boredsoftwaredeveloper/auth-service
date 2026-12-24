package dev.bored.auth.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.security.authentication.password.CompromisedPasswordChecker;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.authentication.password.HaveIBeenPwnedRestApiPasswordChecker;
import org.springframework.web.client.RestClient;

import java.time.Clock;
import java.util.Map;

/**
 * Password hashing: new hashes use Argon2id, while hashes stored with a {@code {bcrypt}} prefix (such as the owner
 * account migrated from Supabase) still verify. {@code DaoAuthenticationProvider} re-hashes a legacy password
 * through {@code IamUserDetailsService#updatePassword} on the next successful login.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Configuration
public class PasswordConfig {

    static final String DEFAULT_ID = "argon2@SpringSecurity_v5_8";
    private static final String PWNED_PASSWORDS_RANGE_API = "https://api.pwnedpasswords.com/range/";
    private static final int PWNED_TIMEOUT_MILLIS = 2000;

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new DelegatingPasswordEncoder(DEFAULT_ID, Map.of(
                DEFAULT_ID, Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8(),
                "bcrypt", new BCryptPasswordEncoder()));
    }

    /** Have I Been Pwned k-anonymity check with short timeouts, so a slow API cannot stall sign-up. */
    @Bean
    public CompromisedPasswordChecker compromisedPasswordChecker() {
        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(PWNED_TIMEOUT_MILLIS);
        requestFactory.setReadTimeout(PWNED_TIMEOUT_MILLIS);
        HaveIBeenPwnedRestApiPasswordChecker checker = new HaveIBeenPwnedRestApiPasswordChecker();
        checker.setRestClient(RestClient.builder().baseUrl(PWNED_PASSWORDS_RANGE_API).requestFactory(requestFactory).build());
        return checker;
    }

    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }
}
