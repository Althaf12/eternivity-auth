package com.eternivity.auth.exception;

import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.Locale;

/**
 * The person proved who they are, but asked for this account to be deleted. They get no session, only a
 * short-lived token that can keep the account ({@code closingToken}), or none once erasing has begun.
 */
public class AccountClosingException extends RuntimeException {

    private final String closingToken;
    private final LocalDate eraseOn;

    public AccountClosingException(LocalDate eraseOn, String closingToken) {
        super(closingToken == null
                ? "This account is being deleted and can no longer be used."
                : "This account will be deleted on "
                        + eraseOn.format(DateTimeFormatter.ofPattern("d MMMM yyyy", Locale.ENGLISH))
                        + ". To keep it, sign in at eternivity.com.");
        this.closingToken = closingToken;
        this.eraseOn = eraseOn;
    }

    public String getClosingToken() {
        return closingToken;
    }

    public LocalDate getEraseOn() {
        return eraseOn;
    }
}
