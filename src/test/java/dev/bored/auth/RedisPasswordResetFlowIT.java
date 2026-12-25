package dev.bored.auth;

import static org.assertj.core.api.Assertions.assertThat;

import dev.bored.auth.support.OAuthFlow;
import dev.bored.auth.support.TestBrowser;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;

/**
 * The password-reset flow again with Redis switched on, as in Cloud Run: the marker that tells an old login cookie from
 * a new one is now serialised into a Redis session and read back, and the session the reset ends is deleted from Redis.
 */
@TestPropertySource(properties = "spring.autoconfigure.exclude=")
class RedisPasswordResetFlowIT extends PasswordResetFlowIT {

    @DynamicPropertySource
    static void redis(DynamicPropertyRegistry registry) {
        RedisSessionFlowIT.redis(registry);
    }

    @LocalServerPort
    private int serverPort;
    @Autowired
    private StringRedisTemplate redis;

    @Test
    void theSignInSessionsOfThisRunAreHeldInRedisSoTheInheritedTestsProveTheProductionStore() throws Exception {
        new OAuthFlow(new TestBrowser(), "http://localhost:" + serverPort).authorize();

        assertThat(redis.keys("auth:session:*")).isNotEmpty();
    }
}
