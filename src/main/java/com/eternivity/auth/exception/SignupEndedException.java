package com.eternivity.auth.exception;

/** This sign-up can no longer be finished: the person has to fill in the form again. */
public class SignupEndedException extends RuntimeException {
    public SignupEndedException(String message) {
        super(message);
    }
}
