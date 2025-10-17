package com.authentication.service;

import com.authentication.model.User;
import com.authentication.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class AuthService {
    private final UserRepository userRepository;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;

    public void registerUser(User user) {
        userRepository.save(user);
    }

    public User loginUser(User user) {
        authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(user.getEmail(), user.getPassword()));
        return userRepository.findByEmail(user.getEmail()).orElseThrow();
    }

    public void logoutUser(String authorizationHeader) {
        if (authorizationHeader != null && authorizationHeader.startsWith("Bearer ")) {
            String token = authorizationHeader.substring(7);
            long expirationTimeMillis = 1000 * 60 * 60 * 24;
            jwtService.blacklistToken(token, expirationTimeMillis);
        }
    }
}
