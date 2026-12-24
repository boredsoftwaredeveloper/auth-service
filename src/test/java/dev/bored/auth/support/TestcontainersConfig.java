package dev.bored.auth.support;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.security.authentication.password.CompromisedPasswordChecker;
import org.springframework.security.authentication.password.CompromisedPasswordDecision;
import org.testcontainers.containers.PostgreSQLContainer;

/**
 * A throw-away PostgreSQL for integration tests, wired in as the datasource through {@code @ServiceConnection},
 * plus hermetic stand-ins for the email sender and the breached-password lookup.
 */
@TestConfiguration(proxyBeanMethods = false)
public class TestcontainersConfig {

    /** The one password the stand-in checker treats as breached. */
    public static final String BREACHED_PASSWORD = "password123456";

    @Bean
    @ServiceConnection
    PostgreSQLContainer<?> postgres() {
        return new PostgreSQLContainer<>("postgres:16-alpine");
    }

    @Bean
    @Primary
    RecordingEmailSender recordingEmailSender() {
        return new RecordingEmailSender();
    }

    @Bean
    @Primary
    CompromisedPasswordChecker stubCompromisedPasswordChecker() {
        return password -> new CompromisedPasswordDecision(BREACHED_PASSWORD.equals(password));
    }
}
