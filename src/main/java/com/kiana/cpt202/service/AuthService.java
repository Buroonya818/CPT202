package com.kiana.cpt202.service;

import com.kiana.cpt202.dto.AuthResponse;
import com.kiana.cpt202.dto.LoginRequest;
import com.kiana.cpt202.dto.RegisterRequest;
import com.kiana.cpt202.entity.User;
import com.kiana.cpt202.enums.UserRole;
import com.kiana.cpt202.exception.AuthException;
import com.kiana.cpt202.repository.UserRepository;
import com.kiana.cpt202.security.JwtProvider;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtProvider jwtProvider;

    public AuthService(UserRepository userRepository,
                       PasswordEncoder passwordEncoder,
                       JwtProvider jwtProvider) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtProvider = jwtProvider;
    }

    public AuthResponse register(RegisterRequest request) {
        if (userRepository.existsByUsername(request.getUsername())) {
            throw AuthException.conflict("Username already exists");
        }

        UserRole role;
        try {
            role = UserRole.valueOf(request.getRole().toUpperCase());
        } catch (IllegalArgumentException e) {
            throw AuthException.badRequest("Invalid role. Must be STUDENT or TEACHER");
        }

        validatePassword(request.getPassword());

        User user = new User(
                request.getUsername(),
                passwordEncoder.encode(request.getPassword()),
                role
        );
        user = userRepository.save(user);

        return AuthResponse.of(user.getId(), user.getUsername(), user.getRole().name(),
                "Registration successful");
    }

    public AuthResponse login(LoginRequest request) {
        User user = userRepository.findByUsername(request.getUsername())
                .orElseThrow(() -> AuthException.unauthorized("Invalid username or password"));

        if (!user.isEnabled()) {
            throw AuthException.forbidden("Account is disabled");
        }

        if (!passwordEncoder.matches(request.getPassword(), user.getPasswordHash())) {
            throw AuthException.unauthorized("Invalid username or password");
        }

        String token = jwtProvider.generateToken(user.getId(), user.getUsername(), user.getRole().name());

        return AuthResponse.of(user.getId(), user.getUsername(), user.getRole().name(),
                "Login successful", token, jwtProvider.getExpirationMs());
    }

    private void validatePassword(String password) {
        if (password.length() < 6) {
            throw AuthException.badRequest("Password must be at least 6 characters");
        }
        if (password.length() > 100) {
            throw AuthException.badRequest("Password must not exceed 100 characters");
        }
    }
}
