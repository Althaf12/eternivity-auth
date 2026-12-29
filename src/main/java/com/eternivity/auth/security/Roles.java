package com.eternivity.auth.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Arrays;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Who is an admin: only the user IDs in {@code app.admin.user-ids}, set on the server. Everyone else is a user.
 * Nothing a person can send or sign up with changes their role.
 */
@Component
public class Roles {

    public static final String ADMIN = "ADMIN";
    public static final String USER = "USER";

    private final Set<String> adminUserIds;

    public Roles(@Value("${app.admin.user-ids:}") String adminUserIds) {
        this.adminUserIds = Arrays.stream(adminUserIds.split(","))
                .map(id -> id.trim().toLowerCase(Locale.ROOT))
                .filter(id -> !id.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
    }

    public String of(UUID userId) {
        return userId != null && adminUserIds.contains(userId.toString()) ? ADMIN : USER;
    }
}
