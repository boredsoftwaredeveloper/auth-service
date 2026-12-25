package dev.bored.auth.security;

import dev.bored.auth.domain.AccountStatus;
import dev.bored.auth.domain.Credential;
import dev.bored.auth.domain.Role;
import dev.bored.auth.domain.UserAccount;
import dev.bored.auth.repository.CredentialRepository;
import dev.bored.auth.repository.UserAccountRepository;
import dev.bored.auth.service.PasswordEpochs;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class IamUserDetailsServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-24T10:00:00Z");

    @Mock
    private UserAccountRepository accounts;
    @Mock
    private CredentialRepository credentials;
    @Mock
    private PasswordEpochs epochs;

    private IamUserDetailsService service;
    private UserAccount account;

    @BeforeEach
    void setUp() {
        service = new IamUserDetailsService(accounts, credentials, Clock.fixed(NOW, ZoneOffset.UTC), epochs);
        account = new UserAccount("owner@test.example", Set.of(Role.OWNER, Role.USER));
        account.setId(UUID.randomUUID());
    }

    private void stubFound() {
        when(accounts.findByEmail("owner@test.example")).thenReturn(Optional.of(account));
        when(credentials.findById(account.getId())).thenReturn(Optional.of(new Credential(account.getId(), "{bcrypt}hash")));
    }

    @Test
    void theLastPasswordResetReadWithTheAccountIsHandedToTheSessionCheck() {
        account.registerPasswordReset(NOW.minusSeconds(60));
        stubFound();

        service.loadUserByUsername("owner@test.example");

        verify(epochs).remember(account.getId(), NOW.minusSeconds(60));
    }

    @Test
    void usernameIsTheAccountIdAndAuthoritiesAreRolePrefixed() {
        stubFound();

        UserDetails details = service.loadUserByUsername("owner@test.example");

        assertThat(details.getUsername()).isEqualTo(account.getId().toString());
        assertThat(details.getPassword()).isEqualTo("{bcrypt}hash");
        assertThat(details.getAuthorities()).extracting(Object::toString).containsExactlyInAnyOrder("ROLE_OWNER", "ROLE_USER");
        assertThat(details.isEnabled() && details.isAccountNonLocked()).isTrue();
    }

    @Test
    void emailIsNormalisedBeforeLookup() {
        stubFound();

        assertThat(service.loadUserByUsername("  Owner@Test.EXAMPLE ").getUsername()).isEqualTo(account.getId().toString());
    }

    @Test
    void unknownEmailIsRejected() {
        when(accounts.findByEmail("nobody@test.example")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.loadUserByUsername("nobody@test.example")).isInstanceOf(UsernameNotFoundException.class);
    }

    @Test
    void blankEmailIsRejectedWithoutTouchingTheDatabase() {
        assertThatThrownBy(() -> service.loadUserByUsername("  ")).isInstanceOf(UsernameNotFoundException.class);
        assertThatThrownBy(() -> service.loadUserByUsername(null)).isInstanceOf(UsernameNotFoundException.class);

        verifyNoInteractions(accounts, credentials);
    }

    @Test
    void accountWithoutCredentialIsRejected() {
        when(accounts.findByEmail("owner@test.example")).thenReturn(Optional.of(account));
        when(credentials.findById(account.getId())).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.loadUserByUsername("owner@test.example")).isInstanceOf(UsernameNotFoundException.class);
    }

    @Test
    void temporaryLockInTheFutureLocksTheAccountAndAPastOneDoesNot() {
        stubFound();
        account.setLockedUntil(NOW.plusSeconds(60));
        assertThat(service.loadUserByUsername("owner@test.example").isAccountNonLocked()).isFalse();

        account.setLockedUntil(NOW.minusSeconds(60));
        assertThat(service.loadUserByUsername("owner@test.example").isAccountNonLocked()).isTrue();
    }

    @Test
    void lockedAndDisabledStatusesAreHonoured() {
        stubFound();
        account.setStatus(AccountStatus.LOCKED);
        assertThat(service.loadUserByUsername("owner@test.example").isAccountNonLocked()).isFalse();

        account.setStatus(AccountStatus.DISABLED);
        assertThat(service.loadUserByUsername("owner@test.example").isEnabled()).isFalse();
    }

    @Test
    void updatePasswordStoresTheNewHashAndReturnsDetailsCarryingIt() {
        Credential credential = new Credential(account.getId(), "{bcrypt}old");
        when(credentials.findById(account.getId())).thenReturn(Optional.of(credential));
        UserDetails current = User.withUsername(account.getId().toString()).password("{bcrypt}old").authorities("ROLE_USER").build();

        UserDetails updated = service.updatePassword(current, "{argon2@SpringSecurity_v5_8}new");

        assertThat(credential.getPasswordHash()).isEqualTo("{argon2@SpringSecurity_v5_8}new");
        assertThat(updated.getPassword()).isEqualTo("{argon2@SpringSecurity_v5_8}new");
        verify(credentials).save(credential);
    }

    @Test
    void updatePasswordForAMissingCredentialStoresNothing() {
        when(credentials.findById(account.getId())).thenReturn(Optional.empty());
        UserDetails current = User.withUsername(account.getId().toString()).password("{bcrypt}old").authorities("ROLE_USER").build();

        service.updatePassword(current, "{argon2@SpringSecurity_v5_8}new");

        verify(credentials, never()).save(any());
    }
}
