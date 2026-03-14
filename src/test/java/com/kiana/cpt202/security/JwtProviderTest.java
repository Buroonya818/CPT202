package com.kiana.cpt202.security;

import io.jsonwebtoken.Claims;
import org.junit.jupiter.api.Test;

import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

class JwtProviderTest {

    private static final String SECRET = Base64.getEncoder()
            .encodeToString("test-secret-key-for-junit-tests-only-32bytes!".getBytes());

    private final JwtProvider jwtProvider = new JwtProvider(SECRET, 3600000L);

    @Test
    void generateToken_andParseBack() {
        String token = jwtProvider.generateToken(1L, "alice", "STUDENT");

        assertNotNull(token);
        assertTrue(jwtProvider.isValid(token));
        assertEquals("alice", jwtProvider.getUsername(token));
        assertEquals(1L, jwtProvider.getUserId(token));
        assertEquals("STUDENT", jwtProvider.getRole(token));
    }

    @Test
    void parseToken_returnsClaims() {
        String token = jwtProvider.generateToken(42L, "bob", "TEACHER");

        Claims claims = jwtProvider.parseToken(token);
        assertEquals("bob", claims.getSubject());
        assertEquals(42L, claims.get("userId", Long.class));
        assertEquals("TEACHER", claims.get("role", String.class));
        assertNotNull(claims.getIssuedAt());
        assertNotNull(claims.getExpiration());
    }

    @Test
    void isValid_returnsFalse_forGarbageToken() {
        assertFalse(jwtProvider.isValid("not.a.jwt"));
    }

    @Test
    void isValid_returnsFalse_forNull() {
        assertFalse(jwtProvider.isValid(null));
    }

    @Test
    void isValid_returnsFalse_forExpiredToken() {
        JwtProvider shortLived = new JwtProvider(SECRET, -1000L);
        String token = shortLived.generateToken(1L, "expired", "STUDENT");

        assertFalse(jwtProvider.isValid(token));
    }

    @Test
    void isValid_returnsFalse_forTokenSignedWithDifferentKey() {
        String otherSecret = Base64.getEncoder()
                .encodeToString("another-secret-key-that-is-32-bytes!!".getBytes());
        JwtProvider otherProvider = new JwtProvider(otherSecret, 3600000L);
        String token = otherProvider.generateToken(1L, "alice", "STUDENT");

        assertFalse(jwtProvider.isValid(token));
    }

    @Test
    void getExpirationMs_returnsConfiguredValue() {
        assertEquals(3600000L, jwtProvider.getExpirationMs());
    }
}
