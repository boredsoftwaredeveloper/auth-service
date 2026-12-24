package dev.bored.auth.config;

import dev.bored.auth.security.IamUserDetailsService;
import dev.bored.auth.security.VerifiedEmailChecker;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * The single authentication provider for form login. It is declared explicitly (instead of relying on the one Spring
 * Boot assembles from the {@code UserDetailsService} bean) only to add the verified-email check after the password
 * has matched; everything else, including re-hashing legacy passwords, keeps the standard behaviour.
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
@Configuration
public class AuthenticationProviderConfig {

    @Bean
    public DaoAuthenticationProvider daoAuthenticationProvider(IamUserDetailsService userDetailsService,
                                                                PasswordEncoder passwordEncoder,
                                                                VerifiedEmailChecker verifiedEmailChecker) {
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider();
        provider.setUserDetailsService(userDetailsService);
        provider.setUserDetailsPasswordService(userDetailsService);
        provider.setPasswordEncoder(passwordEncoder);
        provider.setPostAuthenticationChecks(verifiedEmailChecker);
        return provider;
    }
}
