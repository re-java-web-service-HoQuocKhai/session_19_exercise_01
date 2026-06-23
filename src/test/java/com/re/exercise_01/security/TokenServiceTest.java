package com.re.exercise_01.security;

import io.jsonwebtoken.Claims;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import java.util.Date;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class TokenServiceTest {

    private TokenService tokenService;

    @BeforeEach
    void setUp() {
        tokenService = new TokenService();
    }

    @Test
    void testTokenExpirationIsExactly15Minutes() {
        String username = "testuser";
        String token = tokenService.generateAccessToken(username);
        
        assertNotNull(token);
        assertTrue(tokenService.validateToken(token));

        Claims claims = tokenService.parseToken(token);
        assertEquals(username, claims.getSubject());

        Date issuedAt = claims.getIssuedAt();
        Date expiration = claims.getExpiration();
        
        assertNotNull(issuedAt);
        assertNotNull(expiration);

        long durationMs = expiration.getTime() - issuedAt.getTime();
        long expectedMs = TimeUnit.MINUTES.toMillis(15);
        
        assertEquals(expectedMs, durationMs, "Token expiration duration should be exactly 15 minutes");
    }

    @Test
    void testTokenValidationSuccess() {
        String token = tokenService.generateAccessToken("anotherUser");
        assertTrue(tokenService.validateToken(token));
    }

    @Test
    void testTokenValidationFailureForInvalidToken() {
        assertFalse(tokenService.validateToken("invalidTokenContent"));
        assertFalse(tokenService.validateToken(null));
        assertFalse(tokenService.validateToken(""));
    }
}
