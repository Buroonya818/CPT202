package com.kiana.cpt202.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Schema(description = "Authentication response")
public class AuthResponse {

    @Schema(description = "User ID", example = "1")
    private Long id;

    @Schema(description = "Username", example = "john_doe")
    private String username;

    @Schema(description = "User role", example = "STUDENT")
    private String role;

    @Schema(description = "Response message", example = "Login successful")
    private String message;

    @Schema(description = "JWT access token")
    private String token;

    @Schema(description = "Token expiration time in milliseconds", example = "3600000")
    private Long expiresIn;

    public static AuthResponse of(Long id, String username, String role, String message) {
        AuthResponse r = new AuthResponse();
        r.id = id;
        r.username = username;
        r.role = role;
        r.message = message;
        return r;
    }

    public static AuthResponse of(Long id, String username, String role, String message,
                                   String token, Long expiresIn) {
        AuthResponse r = of(id, username, role, message);
        r.token = token;
        r.expiresIn = expiresIn;
        return r;
    }
}
