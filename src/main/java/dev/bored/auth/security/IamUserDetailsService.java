package dev.bored.auth.security;

import dev.bored.auth.domain.AccountStatus;
import dev.bored.auth.domain.Credential;
import dev.bored.auth.domain.UserAccount;
import dev.bored.auth.repository.CredentialRepository;
import dev.bored.auth.repository.UserAccountRepository;
import dev.bored.auth.service.PasswordEpochs;
import dev.bored.common.util.StringUtils;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsPasswordService;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

/**
 * Loads accounts by email for form login and re-hashes passwords that use an older algorithm.
 * <p>
 * The returned principal is a plain Spring {@link User} whose username is the account id. That id becomes the
 * {@code sub} claim, and a standard {@code User} serialises into the authorization store without custom Jackson
 * mixins. Email and roles are read fresh from the database when a token is issued, so a role change takes
 * effect on the next refresh.
 * </p>
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Service
@RequiredArgsConstructor
public class IamUserDetailsService implements UserDetailsService, UserDetailsPasswordService {

    private static final String ROLE_PREFIX = "ROLE_";

    private final UserAccountRepository accounts;
    private final CredentialRepository credentials;
    private final Clock clock;
    private final PasswordEpochs epochs;

    @Override
    @Transactional(readOnly = true)
    public UserDetails loadUserByUsername(String email) {
        if (StringUtils.isBlank(email)) {
            throw new UsernameNotFoundException("Unknown account");
        }
        UserAccount account = accounts.findByEmail(email.trim().toLowerCase(Locale.ROOT))
                .orElseThrow(() -> new UsernameNotFoundException("Unknown account"));
        Credential credential = credentials.findById(account.getId())
                .orElseThrow(() -> new UsernameNotFoundException("Unknown account"));
        // The sign-in that follows is checked against the last password reset: hand that check the value just read.
        epochs.remember(account.getId(), account.getPasswordChangedAt());

        List<GrantedAuthority> authorities = account.getRoles().stream()
                .<GrantedAuthority>map(role -> new SimpleGrantedAuthority(ROLE_PREFIX + role.name()))
                .toList();
        boolean locked = account.getStatus() == AccountStatus.LOCKED
                || (account.getLockedUntil() != null && account.getLockedUntil().isAfter(clock.instant()));

        return User.withUsername(account.getId().toString())
                .password(credential.getPasswordHash())
                .authorities(authorities)
                .accountLocked(locked)
                .disabled(account.getStatus() == AccountStatus.DISABLED)
                .build();
    }

    @Override
    @Transactional
    public UserDetails updatePassword(UserDetails user, String newPassword) {
        credentials.findById(UUID.fromString(user.getUsername())).ifPresent(credential -> {
            credential.setPasswordHash(newPassword);
            credentials.save(credential);
        });
        return User.withUserDetails(user).password(newPassword).build();
    }
}
