package dev.bored.auth;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.utility.DockerImageName;

/**
 * The whole authorization-code flow again with Redis switched on, as in Cloud Run: login, authorize, token, refresh and
 * logout now run against sessions that are serialised into Redis instead of held in memory.
 */
@TestPropertySource(properties = "spring.autoconfigure.exclude=")
class RedisSessionFlowIT extends AuthorizationCodeFlowIT {

    private static final GenericContainer<?> REDIS =
            new GenericContainer<>(DockerImageName.parse("redis:7-alpine")).withExposedPorts(6379);

    static {
        REDIS.start();
    }

    @DynamicPropertySource
    static void redis(DynamicPropertyRegistry registry) {
        registry.add("spring.data.redis.host", REDIS::getHost);
        registry.add("spring.data.redis.port", () -> REDIS.getMappedPort(6379));
    }

    @LocalServerPort
    private int serverPort;
    @Autowired
    private StringRedisTemplate redis;

    @Test
    void anAuthorizeRequestLeavesItsSessionInRedisUnderTheAuthNamespaceAndNotTheGatewaysDefaultOne() throws Exception {
        URI authorize = URI.create("http://localhost:" + serverPort + "/oauth2/authorize?response_type=code&client_id=" + CLIENT_ID
                + "&scope=openid&state=s&redirect_uri=" + URLEncoder.encode(REDIRECT_URI, StandardCharsets.UTF_8)
                + "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256");

        HttpResponse<String> response = HttpClient.newHttpClient()
                .send(HttpRequest.newBuilder(authorize).build(), HttpResponse.BodyHandlers.ofString());

        assertThat(response.statusCode()).isEqualTo(302);
        assertThat(redis.keys("auth:session:*")).isNotEmpty();
        assertThat(redis.keys("spring:session:*")).isEmpty();
    }
}
