package dev.bored.auth.support;

import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * Shared full-application setup. Every subclass uses the same configuration, so Spring caches one context (and
 * one PostgreSQL container) for the whole test run.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "bored.auth.issuer=https://auth.test.example",
        "bored.auth.frontend-url=https://app.test.example",
        "bored.auth.gateway-base-url=https://api.test.example"
})
@AutoConfigureMockMvc
@Import(TestcontainersConfig.class)
public abstract class AbstractIntegrationTest {

    protected static final String CLIENT_ID = "bored-web";
    protected static final String CLIENT_SECRET = "integration-test-client-secret";
    protected static final String ISSUER = "https://auth.test.example";
    protected static final String FRONTEND_URL = "https://app.test.example";
    protected static final String REDIRECT_URI = "https://api.test.example/login/oauth2/code/bored";

    private static final String SIGNING_KEY = EcTestKeys.newP256Pem();

    @DynamicPropertySource
    static void secrets(DynamicPropertyRegistry registry) {
        registry.add("bored.auth.keys.current", () -> SIGNING_KEY);
        registry.add("bored.auth.client.secret", () -> CLIENT_SECRET);
    }
}
