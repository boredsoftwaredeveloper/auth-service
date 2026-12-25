package dev.bored.auth.security;

import dev.bored.auth.support.MovableClock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CachingRegisteredClientRepositoryTest {

    private static final Duration TTL = Duration.ofMinutes(5);

    @Mock
    private RegisteredClientRepository delegate;

    private final MovableClock clock = new MovableClock();
    private final RegisteredClient client = client("id-1", "bored-web");
    private CachingRegisteredClientRepository repository;

    @BeforeEach
    void setUp() {
        repository = new CachingRegisteredClientRepository(delegate, clock, TTL);
    }

    private static RegisteredClient client(String id, String clientId) {
        return RegisteredClient.withId(id).clientId(clientId).clientSecret("secret")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://app.test.example/callback").build();
    }

    @Test
    void readsTheDatabaseOnceAndServesLookupsByIdAndByClientIdFromMemory() {
        when(delegate.findById("id-1")).thenReturn(client);

        assertThat(repository.findById("id-1")).isSameAs(client);
        assertThat(repository.findById("id-1")).isSameAs(client);
        assertThat(repository.findByClientId("bored-web")).isSameAs(client);

        verify(delegate, times(1)).findById("id-1");
        verify(delegate, never()).findByClientId(any());
    }

    @Test
    void readsTheDatabaseAgainOnceTheTimeToLiveHasPassed() {
        when(delegate.findByClientId("bored-web")).thenReturn(client);
        repository.findByClientId("bored-web");

        clock.advance(TTL.plusSeconds(1));
        repository.findByClientId("bored-web");

        verify(delegate, times(2)).findByClientId("bored-web");
    }

    @Test
    void savingMakesTheNextLookupReadTheDatabase() {
        when(delegate.findByClientId("bored-web")).thenReturn(client);
        repository.findByClientId("bored-web");

        repository.save(client);
        repository.findByClientId("bored-web");

        verify(delegate).save(client);
        verify(delegate, times(2)).findByClientId("bored-web");
    }

    @Test
    void neverRemembersAnUnknownClientSoOneRegisteredLaterIsFoundAtOnce() {
        assertThat(repository.findByClientId("later")).isNull();
        when(delegate.findByClientId("later")).thenReturn(client("id-2", "later"));

        assertThat(repository.findByClientId("later")).isNotNull();
    }

    @Test
    void aBlankKeyIsLeftToTheDelegateToRefuseExactlyAsBefore() {
        when(delegate.findById(" ")).thenThrow(new IllegalArgumentException("id cannot be empty"));

        assertThatThrownBy(() -> repository.findById(" ")).isInstanceOf(IllegalArgumentException.class);
    }
}
