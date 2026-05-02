package com.chamo.dragonballpanel.service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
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
import java.util.function.Function;

@Service
@Log4j2
public class JwetService {

    /**
     * Llave para generar firma jwt
     */
    @Value("${security.jwt.secret-key}")
    private String secretKey;

    /**
     * Tiempo en el que expira el token (ms)
     */
    @Value("${security.jwt.secret-key}")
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

    /**
     *
     * @param token
     * @return Boolean token es valido o no
     */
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

    /**
     *
     * @param token
     * @param <T>
     * @param resolver
     * @return claims del token o uno en especifico.
     */
    public <T> T extractClaims(String token, Function<Claims, T> resolver) {
        final Claims claim = Jwts.parser()
                .verifyWith(getSignKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
        return resolver.apply(claim);
    }

    /**
     *
     * @param token
     * @return nombre de usuario a partir de un token
     */
    public String extractUsername(String token){
        return extractClaims(token, Claims::getSubject);
    }

    /**
     *
     * @param token
     * @return id del usuario a partir de un token
     */
    public Long extractUserId(String token){
        return extractClaims(token, claims -> claims.get("userId", Long.class));
    }

    /**
     *
     * @param token
     * @return rol id del usuario a partir de un token
     */
    public Long extractRolId(String token){
        return extractClaims(token, claims -> claims.get("rolId", Long.class));
    }

    /**
     *
     * @param token
     * @throws Exception
     * @return
     */
    public String refreshToken (String token) throws Exception {
        Claims claims;
        try{
            claims = Jwts.parser()
                    .verifyWith(getSignKey())
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();

        } catch (ExpiredJwtException e){
            throw new Exception("Token is expired: " + e.getMessage());
        } catch (JwtException e) {
            throw new RuntimeException("Token is invalid: " + e.getMessage());
        } catch (Exception e){
            throw new RuntimeException("Server error: " + e.getMessage());
        }

        return generateToken(claims.get("userId", Long.class),
                claims.get("rolId", Long.class),
                claims.getSubject());
    }
}
