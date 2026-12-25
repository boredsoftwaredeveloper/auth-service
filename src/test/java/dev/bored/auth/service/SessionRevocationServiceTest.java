package dev.bored.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;

@ExtendWith(MockitoExtension.class)
class SessionRevocationServiceTest {

    private final UUID accountId = UUID.randomUUID();

    @Mock
    private JdbcTemplate jdbc;
    @Mock
    private OAuth2AuthorizationService authorizations;
    @Mock
    private RevocationService revocations;

    private SessionRevocationService service() {
        return new SessionRevocationService(jdbc, authorizations, revocations);
    }

    private void accountHasSessions(String... ids) {
        when(jdbc.queryForList(anyString(), eq(String.class), eq(accountId.toString()))).thenReturn(List.of(ids));
    }

    @Test
    void everySessionIsDeletedAndDenylistedByItsAuthorizationId() {
        OAuth2Authorization first = mock(OAuth2Authorization.class);
        OAuth2Authorization second = mock(OAuth2Authorization.class);
        accountHasSessions("auth-1", "auth-2");
        when(authorizations.findById("auth-1")).thenReturn(first);
        when(authorizations.findById("auth-2")).thenReturn(second);

        int ended = service().revokeAllFor(accountId);

        assertThat(ended).isEqualTo(2);
        InOrder order = inOrder(authorizations, revocations);
        order.verify(authorizations).remove(first);
        order.verify(revocations).revokeSession("auth-1");
        order.verify(authorizations).remove(second);
        order.verify(revocations).revokeSession("auth-2");
    }

    @Test
    void aSessionWhoseAuthorizationIsAlreadyGoneIsStillDenylisted() {
        accountHasSessions("auth-1");
        when(authorizations.findById("auth-1")).thenReturn(null);

        service().revokeAllFor(accountId);

        verify(authorizations, never()).remove(any());
        verify(revocations).revokeSession("auth-1");
    }

    @Test
    void anAccountWithoutSessionsChangesNothing() {
        accountHasSessions();

        assertThat(service().revokeAllFor(accountId)).isZero();

        verifyNoInteractions(authorizations, revocations);
    }
}
