package dev.bored.auth.web;

import dev.bored.auth.dto.CsrfTokenResponse;
import dev.bored.auth.dto.ForgotPasswordRequest;
import dev.bored.auth.dto.RegistrationRequest;
import dev.bored.auth.dto.ResendVerificationRequest;
import dev.bored.auth.dto.ResetPasswordRequest;
import dev.bored.auth.dto.VerifyEmailRequest;
import dev.bored.auth.service.PasswordResetService;
import dev.bored.auth.service.RegistrationService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * JSON endpoints the Angular app calls for sign-up, email verification and password reset. Responses for sign-up,
 * resend and forgot-password are identical whether or not the address exists.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@RestController
@RequestMapping("/api")
@RequiredArgsConstructor
public class AccountController {

    private final RegistrationService registrationService;
    private final PasswordResetService passwordResetService;

    /** Hands the token to the Angular app; the {@code CsrfCookieFilter} makes sure the matching cookie is set too. */
    @GetMapping("/csrf")
    public CsrfTokenResponse csrf(CsrfToken token) {
        return new CsrfTokenResponse(token.getHeaderName(), token.getParameterName(), token.getToken());
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public void register(@Valid @RequestBody RegistrationRequest request) {
        registrationService.register(request.email(), request.password());
    }

    @PostMapping("/verify-email")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void verifyEmail(@Valid @RequestBody VerifyEmailRequest request) {
        registrationService.verifyEmail(request.token());
    }

    @PostMapping("/verify-email/resend")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public void resendVerification(@Valid @RequestBody ResendVerificationRequest request) {
        registrationService.resendVerification(request.email());
    }

    @PostMapping("/forgot-password")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public void forgotPassword(@Valid @RequestBody ForgotPasswordRequest request) {
        passwordResetService.requestReset(request.email());
    }

    @PostMapping("/reset-password")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void resetPassword(@Valid @RequestBody ResetPasswordRequest request) {
        passwordResetService.reset(request.token(), request.password());
    }
}
