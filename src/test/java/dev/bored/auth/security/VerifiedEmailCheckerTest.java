package dev.bored.auth.security;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.when;

import dev.bored.auth.domain.Role;
import dev.bored.auth.domain.UserAccount;
import dev.bored.auth.repository.UserAccountRepository;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;

@ExtendWith(MockitoExtension.class)
class VerifiedEmailCheckerTest {

    @Mock
    private UserAccountRepository accounts;

    private UserDetails principalFor(UUID id) {
        return User.withUsername(id.toString()).password("x").authorities("ROLE_USER").build();
    }

    private UserAccount account(UUID id, Instant verifiedAt) {
        UserAccount account = new UserAccount("owner@test.example", Set.of(Role.USER));
        account.setId(id);
        account.setEmailVerifiedAt(verifiedAt);
        return account;
    }

    @Test
    void aVerifiedAccountPasses() {
        UUID id = UUID.randomUUID();
        when(accounts.findById(id)).thenReturn(Optional.of(account(id, Instant.now())));

        assertThatCode(() -> new VerifiedEmailChecker(accounts).check(principalFor(id))).doesNotThrowAnyException();
    }

    @Test
    void anUnverifiedAccountIsRefused() {
        UUID id = UUID.randomUUID();
        when(accounts.findById(id)).thenReturn(Optional.of(account(id, null)));

        assertThatThrownBy(() -> new VerifiedEmailChecker(accounts).check(principalFor(id)))
                .isInstanceOf(EmailNotVerifiedException.class);
    }

    @Test
    void aMissingAccountIsRefused() {
        UUID id = UUID.randomUUID();
        when(accounts.findById(id)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> new VerifiedEmailChecker(accounts).check(principalFor(id)))
                .isInstanceOf(EmailNotVerifiedException.class);
    }
}
