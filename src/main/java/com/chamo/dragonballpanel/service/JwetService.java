package com.chamo.dragonballpanel.service;

import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import lombok.extern.log4j.Log4j2;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.util.Date;
import java.util.Map;

@Service
@Log4j2
public class JwetService {

    /**
     * Llave para generar firma jwt
     */
    @Value("security.jwt.secret-key")
    private String secretKey;

    /**
     * Tiempo en el que expira el token (ms)
     */
    @Value("security.jwt.secret-key")
    private String tokenExpiration;

    /**
     * Generar firma secreta apartir de la secretKey
     * @return SecretKey
     */
    private SecretKey getSignKey() {
        byte[] keyBytes = Decoders.BASE64.decode(secretKey);
        return Keys.hmacShaKeyFor(keyBytes);
    };

    /**
     *
     * @param userId
     * @param rolId
     * @param userName
     * @return String token generado con los datos del usuario
     */
    public String generateToken(Long userId, Long rolId, String userName) {
        return Jwts.builder()
                .claims(Map.of("userId", userId))
                .claims(Map.of("rolId", rolId))
                .subject(userName)
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + Long.parseLong(tokenExpiration)))
                .signWith(getSignKey())
                .compact();
    }

    public boolean isValidatedToken(String token) {
        try{
            Jwts.parser().verifyWith(getSignKey()).build().parseSignedClaims(token);
            return true;
        } catch (JwtException e){
            log.error("Invalid token");
            return false;
        } catch (Exception e){
            log.error("Unexpected error: " + e.getMessage());
            return false;
        }
    }
}
