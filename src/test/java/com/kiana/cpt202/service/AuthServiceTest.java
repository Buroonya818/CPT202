package com.kiana.cpt202.service;

import com.kiana.cpt202.dto.AuthResponse;
import com.kiana.cpt202.dto.LoginRequest;
import com.kiana.cpt202.dto.RegisterRequest;
import com.kiana.cpt202.entity.User;
import com.kiana.cpt202.exception.AuthException;
import com.kiana.cpt202.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
class AuthServiceTest {

    @Autowired
    private AuthService authService;

    @Autowired
    private UserRepository userRepository;

    @BeforeEach
    void setUp() {
        userRepository.deleteAll();
    }

    // --- register ---

    @Test
    void register_success() {
        RegisterRequest req = new RegisterRequest();
        req.setUsername("alice");
        req.setPassword("pass123");
        req.setRole("STUDENT");

        AuthResponse res = authService.register(req);

        assertEquals("alice", res.getUsername());
        assertEquals("STUDENT", res.getRole());
        assertNotNull(res.getId());
        assertNull(res.getToken());
        assertTrue(userRepository.existsByUsername("alice"));
    }

    @Test
    void register_duplicateUsername_throws409() {
        RegisterRequest req = new RegisterRequest();
        req.setUsername("bob");
        req.setPassword("pass123");
        req.setRole("TEACHER");
        authService.register(req);

        RegisterRequest dup = new RegisterRequest();
        dup.setUsername("bob");
        dup.setPassword("pass456");
        dup.setRole("STUDENT");

        AuthException ex = assertThrows(AuthException.class, () -> authService.register(dup));
        assertEquals(HttpStatus.CONFLICT, ex.getStatus());
    }

    @Test
    void register_invalidRole_throws400() {
        RegisterRequest req = new RegisterRequest();
        req.setUsername("charlie");
        req.setPassword("pass123");
        req.setRole("ADMIN");

        AuthException ex = assertThrows(AuthException.class, () -> authService.register(req));
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
    }

    @Test
    void register_shortPassword_throws400() {
        RegisterRequest req = new RegisterRequest();
        req.setUsername("dave");
        req.setPassword("123");
        req.setRole("STUDENT");

        AuthException ex = assertThrows(AuthException.class, () -> authService.register(req));
        assertEquals(HttpStatus.BAD_REQUEST, ex.getStatus());
    }

    // --- login ---

    @Test
    void login_success_returnsToken() {
        RegisterRequest reg = new RegisterRequest();
        reg.setUsername("eve");
        reg.setPassword("pass123");
        reg.setRole("STUDENT");
        authService.register(reg);

        LoginRequest login = new LoginRequest();
        login.setUsername("eve");
        login.setPassword("pass123");

        AuthResponse res = authService.login(login);
        assertEquals("eve", res.getUsername());
        assertEquals("STUDENT", res.getRole());
        assertNotNull(res.getToken());
        assertNotNull(res.getExpiresIn());
        assertTrue(res.getExpiresIn() > 0);
    }

    @Test
    void login_wrongPassword_throws401() {
        RegisterRequest reg = new RegisterRequest();
        reg.setUsername("frank");
        reg.setPassword("pass123");
        reg.setRole("STUDENT");
        authService.register(reg);

        LoginRequest login = new LoginRequest();
        login.setUsername("frank");
        login.setPassword("wrong");

        AuthException ex = assertThrows(AuthException.class, () -> authService.login(login));
        assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatus());
    }

    @Test
    void login_nonexistentUser_throws401() {
        LoginRequest login = new LoginRequest();
        login.setUsername("ghost");
        login.setPassword("pass123");

        AuthException ex = assertThrows(AuthException.class, () -> authService.login(login));
        assertEquals(HttpStatus.UNAUTHORIZED, ex.getStatus());
    }

    @Test
    void login_disabledAccount_throws403() {
        RegisterRequest reg = new RegisterRequest();
        reg.setUsername("hal");
        reg.setPassword("pass123");
        reg.setRole("STUDENT");
        authService.register(reg);

        User user = userRepository.findByUsername("hal").orElseThrow();
        user.setEnabled(false);
        userRepository.save(user);

        LoginRequest login = new LoginRequest();
        login.setUsername("hal");
        login.setPassword("pass123");

        AuthException ex = assertThrows(AuthException.class, () -> authService.login(login));
        assertEquals(HttpStatus.FORBIDDEN, ex.getStatus());
    }
}
