package dev.bored.auth;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.bored.auth.support.AbstractIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Redis switched on, as in Cloud Run, but with nothing listening. The rate limiter fails open, so an unreachable
 * Redis must not turn the health endpoint into a 503.
 */
@TestPropertySource(properties = {
        "spring.autoconfigure.exclude=",
        "spring.data.redis.host=127.0.0.1",
        "spring.data.redis.port=1"
})
class RedisUnavailableHealthIT extends AbstractIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void healthStaysUpWhenRedisCannotBeReached() throws Exception {
        mockMvc.perform(get("/actuator/health")).andExpect(status().isOk());
    }
}
