package dev.bored.auth.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableAsync;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * Enables {@code @Async}, which runs on Spring Boot's auto-configured application task executor, and
 * {@code @Scheduled} housekeeping.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Configuration
@EnableAsync
@EnableScheduling
public class AsyncConfig {
}
