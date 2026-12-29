package com.eternivity.auth.exception;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.Map;

/**
 * Turns input errors that a controller does not catch itself into a 400 with the usual
 * {"message": ...} body, instead of a server error.
 */
@RestControllerAdvice
public class ApiExceptionHandler {

    @ExceptionHandler(BadRequestException.class)
    public ResponseEntity<Map<String, String>> badRequest(BadRequestException e) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("message", e.getMessage()));
    }

    @ExceptionHandler(UserAlreadyExistsException.class)
    public ResponseEntity<Map<String, String>> alreadyExists(UserAlreadyExistsException e) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("code", "ALREADY_EXISTS", "message", e.getMessage()));
    }

    @ExceptionHandler(SignupEndedException.class)
    public ResponseEntity<Map<String, String>> signupEnded(SignupEndedException e) {
        return ResponseEntity.status(HttpStatus.GONE).body(Map.of("code", "SIGNUP_ENDED", "message", e.getMessage()));
    }

    @ExceptionHandler(TooManyAttemptsException.class)
    public ResponseEntity<Map<String, String>> tooMany(TooManyAttemptsException e) {
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).body(Map.of("message", e.getMessage()));
    }

    @ExceptionHandler(MailSendingException.class)
    public ResponseEntity<Map<String, String>> mailNotSent(MailSendingException e) {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(Map.of("message", e.getMessage()));
    }

    /** Every way of signing in answers this for an account whose owner asked to delete it. */
    @ExceptionHandler(AccountClosingException.class)
    public ResponseEntity<Map<String, String>> accountClosing(AccountClosingException e) {
        Map<String, String> body = new java.util.HashMap<>();
        body.put("code", "ACCOUNT_CLOSING");
        body.put("message", e.getMessage());
        if (e.getClosingToken() != null) {
            body.put("closingToken", e.getClosingToken());
            body.put("eraseOn", e.getEraseOn().toString());
        }
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(body);
    }

    /** A form field failed its @Valid rule: say which one, instead of an empty 403 from /error. */
    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, String>> invalidField(MethodArgumentNotValidException e) {
        FieldError field = e.getBindingResult().getFieldError();
        String message = field == null
                ? "Some details are not valid"
                : (field.getDefaultMessage() == null ? field.getField() + " is not valid" : field.getDefaultMessage());
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("message", message));
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, String>> unreadable(HttpMessageNotReadableException e) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("message", "The request could not be read"));
    }
}
