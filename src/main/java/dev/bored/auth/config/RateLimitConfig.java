package dev.bored.auth.config;

import dev.bored.auth.security.RateLimiter;
import dev.bored.auth.security.RedisRateLimiter;
import dev.bored.auth.security.SlidingWindowRateLimiter;
import dev.bored.auth.security.TieredRateLimiter;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.Clock;

/**
 * Chooses the limiter: per-instance memory only, or memory plus the shared Redis store when Redis is configured
 * ({@code REDIS_HOST} set and Spring Boot's Redis auto-configuration not excluded; see {@code application.yml}).
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
@Configuration
public class RateLimitConfig {

    @Bean
    public RateLimiter rateLimiter(Clock clock, ObjectProvider<StringRedisTemplate> redis) {
        SlidingWindowRateLimiter local = new SlidingWindowRateLimiter(clock);
        StringRedisTemplate template = redis.getIfAvailable();
        return template == null ? local : new TieredRateLimiter(local, new RedisRateLimiter(template, clock), clock);
    }
}
