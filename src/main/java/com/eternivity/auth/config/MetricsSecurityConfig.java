package com.eternivity.auth.config;

import org.springframework.boot.security.autoconfigure.actuate.web.servlet.EndpointRequest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Lets the dashboard read health and metrics without signing in, on the local management port only.
 * EndpointRequest never matches requests on the app's own port while the two ports differ, so there
 * {@link SecurityConfig} still decides everything.
 */
@Configuration
public class MetricsSecurityConfig {

    @Bean
    @Order(1)
    public SecurityFilterChain metricsFilterChain(HttpSecurity http) throws Exception {
        http
            .securityMatcher(EndpointRequest.to("health", "prometheus"))
            .csrf(csrf -> csrf.disable())
            .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(auth -> auth.anyRequest().permitAll());
        return http.build();
    }
}
