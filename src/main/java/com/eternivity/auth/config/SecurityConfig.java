package com.eternivity.auth.config;

import com.eternivity.auth.security.JwtAuthenticationFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthenticationFilter;

    public SecurityConfig(JwtAuthenticationFilter jwtAuthenticationFilter) {
        this.jwtAuthenticationFilter = jwtAuthenticationFilter;
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration authConfig) throws Exception {
        return authConfig.getAuthenticationManager();
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            // Enable CORS - uses the CorsConfigurationSource bean from WebConfig
            .cors(Customizer.withDefaults())
            // CSRF protection is disabled because this is a stateless REST API. The HttpOnly cookies
            // are SameSite=Lax, so other websites cannot send requests that carry them.
            .csrf(csrf -> csrf.disable())
            .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(auth -> auth
                // Allow preflight OPTIONS requests
                .requestMatchers(HttpMethod.OPTIONS, "/**").permitAll()
                // Public auth endpoints
                .requestMatchers("/api/auth/register", "/api/auth/login", "/api/auth/refresh", "/api/auth/google").permitAll()
                // Finishing a sign-up (public - uses the token /register gave and the emailed code)
                .requestMatchers("/api/auth/register/verify", "/api/auth/register/resend").permitAll()
                // Keeping an account that is about to be deleted (public - uses the token sign-in gave)
                .requestMatchers("/api/auth/deletion/cancel").permitAll()
                // Password reset endpoints (public - no auth required)
                .requestMatchers("/api/auth/forgot-password", "/api/auth/reset-password").permitAll()
                // MFA verification during login (public - uses temp token, not regular auth)
                .requestMatchers("/api/auth/mfa/verify").permitAll()
                // MFA management endpoints (require authentication: setup, enable, disable, status)
                .requestMatchers("/api/auth/mfa/setup", "/api/auth/mfa/enable", "/api/auth/mfa/disable", "/api/auth/mfa/status").authenticated()
                // Protected endpoints
                // Sign-out must work after the access cookie has expired: it revokes the refresh
                // token the browser sends and clears the cookies (global sign-out still needs a session)
                .requestMatchers("/api/auth/logout").permitAll()
                // Spring's error page, so a client sees the real status instead of 401
                .requestMatchers("/error").permitAll()
                .requestMatchers("/api/auth/me", "/api/auth/password-reset", "/api/auth/set-password").authenticated()
                .anyRequest().authenticated()
            )
            // Not signed in is 401, which every frontend answers by refreshing the session.
            // (Spring's default here was 403, so the portal showed people as signed out.)
            .exceptionHandling(e -> e.authenticationEntryPoint(
                    new org.springframework.security.web.authentication.HttpStatusEntryPoint(org.springframework.http.HttpStatus.UNAUTHORIZED)))
            .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }
}
