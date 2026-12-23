package com.eternivity.auth.dto;

/**
 * Proof that the account's owner is asking: the password or a new Google sign-in, and the
 * authenticator code when two-step sign-in is on.
 */
public record AccountDeletionRequest(String password, String googleCredential, String code) {
}
