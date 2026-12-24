package dev.bored.auth.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableAsync;

/**
 * Enables {@code @Async}, which runs on Spring Boot's auto-configured application task executor.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Configuration
@EnableAsync
public class AsyncConfig {
}
