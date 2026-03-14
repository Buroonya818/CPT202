package com.kiana.cpt202.service;

import com.kiana.cpt202.security.JwtProvider;
import com.kiana.cpt202.service.impl.HeaderCurrentUserService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

class CurrentUserServiceTest {

    private static final String SECRET = Base64.getEncoder()
            .encodeToString("test-secret-key-for-junit-tests-only-32bytes!".getBytes());

    private final JwtProvider jwtProvider = new JwtProvider(SECRET, 3600000L);
    private final CurrentUserService service = new HeaderCurrentUserService(jwtProvider);

    @AfterEach
    void tearDown() {
        RequestContextHolder.resetRequestAttributes();
    }

    @Test
    void returnsUserIdFromBearerToken() {
        String token = jwtProvider.generateToken(42L, "testuser", "STUDENT");
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("Authorization", "Bearer " + token);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));

        assertEquals(42L, service.getCurrentUserId());
    }

    @Test
    void returnsRoleFromBearerToken() {
        String token = jwtProvider.generateToken(1L, "testuser", "STUDENT");
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("Authorization", "Bearer " + token);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));

        assertEquals("STUDENT", service.getCurrentUserRole());
    }

    @Test
    void returnsNullWhenNoAuthorizationHeader() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));

        assertNull(service.getCurrentUserId());
        assertNull(service.getCurrentUserRole());
    }

    @Test
    void returnsNullWhenNoRequestContext() {
        assertNull(service.getCurrentUserId());
        assertNull(service.getCurrentUserRole());
    }

    @Test
    void returnsNullWhenInvalidToken() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("Authorization", "Bearer invalid.token.here");
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));

        assertNull(service.getCurrentUserId());
        assertNull(service.getCurrentUserRole());
    }
}
