package com.eternivity.auth.security;

import com.eternivity.auth.exception.BadRequestException;

import java.nio.charset.StandardCharsets;

/**
 * One set of password rules for every place a password is chosen (audit L1). bcrypt only reads
 * the first 72 bytes, so a longer new password is refused instead of silently shortened.
 */
public final class PasswordRules {

    public static final int MIN_CHARS = 8;
    public static final int MAX_BYTES = 72;

    private PasswordRules() {
    }

    /** For a password being set: register, set, change or reset. */
    public static void requireAcceptable(String password) {
        if (password == null || password.length() < MIN_CHARS) {
            throw new BadRequestException("Password must be at least " + MIN_CHARS + " characters long");
        }
        if (password.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES) {
            throw new BadRequestException("Password is too long. Use at most 72 bytes (about 72 letters or digits).");
        }
    }

    /**
     * For checking a password against a stored hash. Older accounts could save up to 100 characters,
     * of which bcrypt kept 72 bytes; checking the same 72 bytes keeps those accounts working on
     * libraries that now refuse longer input.
     */
    public static String forCheck(String password) {
        if (password == null) {
            return "";
        }
        byte[] bytes = password.getBytes(StandardCharsets.UTF_8);
        if (bytes.length <= MAX_BYTES) {
            return password;
        }
        StringBuilder out = new StringBuilder();
        int used = 0;
        for (int i = 0; i < password.length(); ) {
            int cp = password.codePointAt(i);
            int len = new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8).length;
            if (used + len > MAX_BYTES) {
                break;
            }
            out.appendCodePoint(cp);
            used += len;
            i += Character.charCount(cp);
        }
        return out.toString();
    }
}
