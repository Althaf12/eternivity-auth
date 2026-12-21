package com.eternivity.auth.exception;

/**
 * An account has had too many failed sign-ins recently. Extends the credentials error so any
 * caller that only knows that one still refuses the sign-in.
 */
public class TooManyAttemptsException extends InvalidCredentialsException {
    public TooManyAttemptsException(String message) {
        super(message);
    }
}
