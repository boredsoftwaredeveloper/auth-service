package dev.bored.auth.security;

import dev.bored.common.util.StringUtils;
import lombok.RequiredArgsConstructor;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

/**
 * Keeps registered clients in memory for a short time. There is one client and it only changes when
 * {@link RegisteredClientSeeder} runs at startup, but Spring reads it again for every authorization it loads: about a
 * dozen reads for one sign-in and sign-out, each a round trip over the long link to the database. Unknown clients are
 * never remembered, so a client registered later is found at once.
 *
 * @author Bored Software Developer
 * @since 2026-12-25
 */
@RequiredArgsConstructor
public class CachingRegisteredClientRepository implements RegisteredClientRepository {

    private final RegisteredClientRepository delegate;
    private final Clock clock;
    private final Duration timeToLive;
    private final Map<String, Remembered> byId = new ConcurrentHashMap<>();
    private final Map<String, Remembered> byClientId = new ConcurrentHashMap<>();

    @Override
    public void save(RegisteredClient registeredClient) {
        delegate.save(registeredClient);
        byId.clear();
        byClientId.clear();
    }

    @Override
    public RegisteredClient findById(String id) {
        return find(byId, id, delegate::findById);
    }

    @Override
    public RegisteredClient findByClientId(String clientId) {
        return find(byClientId, clientId, delegate::findByClientId);
    }

    private RegisteredClient find(Map<String, Remembered> cache, String key, Function<String, RegisteredClient> load) {
        if (StringUtils.isBlank(key)) {
            return load.apply(key);
        }
        Instant now = clock.instant();
        Remembered hit = cache.get(key);
        if (hit != null && hit.expiresAt().isAfter(now)) {
            return hit.client();
        }
        RegisteredClient loaded = load.apply(key);
        if (loaded != null) {
            Remembered remembered = new Remembered(loaded, now.plus(timeToLive));
            byId.put(loaded.getId(), remembered);
            byClientId.put(loaded.getClientId(), remembered);
        }
        return loaded;
    }

    private record Remembered(RegisteredClient client, Instant expiresAt) {
    }
}
