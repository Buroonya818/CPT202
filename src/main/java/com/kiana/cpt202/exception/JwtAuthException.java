package com.kiana.cpt202.exception;

import org.springframework.http.HttpStatus;

public class JwtAuthException extends RuntimeException {

    private final HttpStatus status;

    public JwtAuthException(String message) {
        super(message);
        this.status = HttpStatus.UNAUTHORIZED;
    }

    public JwtAuthException(String message, Throwable cause) {
        super(message, cause);
        this.status = HttpStatus.UNAUTHORIZED;
    }

    public HttpStatus getStatus() {
        return status;
    }
}
