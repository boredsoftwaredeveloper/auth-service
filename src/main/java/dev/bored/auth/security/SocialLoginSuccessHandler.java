package dev.bored.auth.security;

import dev.bored.auth.domain.SocialProvider;
import dev.bored.auth.domain.UserAccount;
import dev.bored.auth.service.SocialLoginException;
import dev.bored.auth.service.SocialLoginException.Reason;
import dev.bored.auth.service.SocialLoginService;
import dev.bored.auth.service.SocialProfile;
import dev.bored.common.util.StringUtils;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.AuthenticationDetailsSource;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.WebAuthenticationDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Turns a successful provider sign-in into the same kind of session a password sign-in creates.
 * <p>
 * Spring Security has authenticated a Google or GitHub user by now. That authentication is replaced by one for our own
 * account: a plain Spring {@link User} named by the account id (what the token and logout code expect) with the
 * account's roles, marked {@link IamTokenCustomizer#FEDERATED_AUTHORITY} so tokens say the person did not use a
 * password. Then the flow carries on exactly as after a password sign-in: the saved {@code /oauth2/authorize} request,
 * or the gateway's sign-in when the popup was opened directly.
 * </p>
 * <p>
 * Anything that goes wrong (a refusal, a missing field, a database error) ends the session and sends the person back
 * to the login page with the generic error. It never leaves the provider's authentication behind.
 * </p>
 *
 * @author Bored Software Developer
 * @since 2026-12-25
 */
@Slf4j
@RequiredArgsConstructor
public class SocialLoginSuccessHandler implements AuthenticationSuccessHandler {

    private static final String ROLE_PREFIX = "ROLE_";
    private static final String SUBJECT_ATTRIBUTE = "sub";
    private static final String GITHUB_ID_ATTRIBUTE = "id";

    private final SocialLoginService socialLogin;
    private final AuthenticationSuccessHandler continuation;
    private final AuthenticationFailureHandler refusal;

    private final SecurityContextRepository contexts = new HttpSessionSecurityContextRepository();
    private final SecurityContextHolderStrategy holder = SecurityContextHolder.getContextHolderStrategy();
    private final AuthenticationDetailsSource<HttpServletRequest, WebAuthenticationDetails> detailsSource =
            new WebAuthenticationDetailsSource();

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                        Authentication authentication) throws IOException, ServletException {
        Authentication signedIn;
        try {
            UserAccount account = socialLogin.signIn(profileOf(authentication));
            signedIn = authenticationFor(account, request);
        } catch (SocialLoginException e) {
            log.warn("Social sign-in refused: {}", e.getReason());
            reject(request, response);
            return;
        } catch (RuntimeException e) {
            log.error("Social sign-in failed", e);
            reject(request, response);
            return;
        }
        SecurityContext context = holder.createEmptyContext();
        context.setAuthentication(signedIn);
        holder.setContext(context);
        contexts.saveContext(context, request, response);
        continuation.onAuthenticationSuccess(request, response, signedIn);
    }

    private static SocialProfile profileOf(Authentication authentication) {
        if (!(authentication instanceof OAuth2AuthenticationToken token)) {
            throw new SocialLoginException(Reason.INVALID_PROFILE);
        }
        SocialProvider provider = SocialProvider.fromRegistrationId(token.getAuthorizedClientRegistrationId())
                .orElseThrow(() -> new SocialLoginException(Reason.INVALID_PROFILE));
        Map<String, Object> attributes = token.getPrincipal().getAttributes();
        String subject = text(attributes.get(provider == SocialProvider.GOOGLE ? SUBJECT_ATTRIBUTE : GITHUB_ID_ATTRIBUTE));
        if (StringUtils.isBlank(subject)) {
            throw new SocialLoginException(Reason.INVALID_PROFILE);
        }
        return new SocialProfile(provider, subject, text(attributes.get("email")),
                Boolean.TRUE.equals(attributes.get("email_verified")));
    }

    private Authentication authenticationFor(UserAccount account, HttpServletRequest request) {
        List<GrantedAuthority> authorities = new ArrayList<>();
        account.getRoles().forEach(role -> authorities.add(new SimpleGrantedAuthority(ROLE_PREFIX + role.name())));
        authorities.add(new SimpleGrantedAuthority(IamTokenCustomizer.FEDERATED_AUTHORITY));
        User principal = new User(account.getId().toString(), "", authorities);
        principal.eraseCredentials();
        UsernamePasswordAuthenticationToken signedIn = UsernamePasswordAuthenticationToken.authenticated(principal, null, authorities);
        signedIn.setDetails(detailsSource.buildDetails(request));
        return signedIn;
    }

    private void reject(HttpServletRequest request, HttpServletResponse response) throws IOException, ServletException {
        holder.clearContext();
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        refusal.onAuthenticationFailure(request, response, new BadCredentialsException("Social sign-in refused"));
    }

    private static String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }
}
