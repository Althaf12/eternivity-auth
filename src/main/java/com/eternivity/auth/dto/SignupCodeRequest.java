package com.eternivity.auth.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

/** The code from the sign-up email. Asking for another email needs only the token. */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class SignupCodeRequest {

    @NotBlank(message = "Start again by creating your account")
    private String signupToken;

    private String code;
}
