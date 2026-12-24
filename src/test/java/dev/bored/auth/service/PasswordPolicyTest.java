package dev.bored.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.when;

import dev.bored.common.exception.GenericException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.password.CompromisedPasswordChecker;
import org.springframework.security.authentication.password.CompromisedPasswordDecision;

@ExtendWith(MockitoExtension.class)
class PasswordPolicyTest {

    @Mock
    private CompromisedPasswordChecker checker;

    private PasswordPolicy policy;

    @BeforeEach
    void setUp() {
        policy = new PasswordPolicy(checker);
    }

    @Test
    void acceptsALongEnoughPasswordThatIsNotBreached() {
        when(checker.check("S3cret-passw0rd!")).thenReturn(new CompromisedPasswordDecision(false));

        assertThatCode(() -> policy.check("S3cret-passw0rd!")).doesNotThrowAnyException();
    }

    @Test
    void rejectsPasswordsOutsideTheLengthBounds() {
        assertThatThrownBy(() -> policy.check("short-pass1")).isInstanceOfSatisfying(GenericException.class,
                error -> assertThat(error.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST));
        assertThatThrownBy(() -> policy.check("x".repeat(129))).isInstanceOf(GenericException.class);
        assertThatThrownBy(() -> policy.check(null)).isInstanceOf(GenericException.class);
    }

    @Test
    void rejectsABreachedPassword() {
        when(checker.check("password123456")).thenReturn(new CompromisedPasswordDecision(true));

        assertThatThrownBy(() -> policy.check("password123456")).isInstanceOfSatisfying(GenericException.class, error -> {
            assertThat(error.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST);
            assertThat(error.getMessage()).contains("data breach");
        });
    }

    @Test
    void acceptsThePasswordWhenTheBreachServiceIsUnreachable() {
        when(checker.check("S3cret-passw0rd!")).thenThrow(new IllegalStateException("timeout"));

        assertThatCode(() -> policy.check("S3cret-passw0rd!")).doesNotThrowAnyException();
    }
}
