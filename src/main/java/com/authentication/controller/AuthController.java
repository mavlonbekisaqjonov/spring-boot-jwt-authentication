package com.authentication.controller;

import com.authentication.model.User;
import com.authentication.service.AuthService;
import com.authentication.service.JwtService;
import com.authentication.service.UserService;
import lombok.RequiredArgsConstructor;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;
    private final JwtService jwtService;
    private final UserService userService;

    @PostMapping("/register")
    public ResponseEntity<String> registerUser(@RequestBody User user) {
        try {
            authService.registerUser(user);
            return ResponseEntity.ok().body("User Registered Successfully");
        } catch (DataIntegrityViolationException e) {
            return ResponseEntity.badRequest().body("User With This Email Already Exists");
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("Unexpected Exception: " + e);
        }
    }

    @PostMapping("/login")
    public ResponseEntity<String> loginUser(@RequestBody User user) {
        try {
            User savedUser = authService.loginUser(user);
            return ResponseEntity.ok().header("RefreshToken", jwtService.generateRefreshToken(user)).header("Authorization", "Bearer " + jwtService.generateToken(new HashMap<>(), savedUser)).body("User Logged In Successfully");
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("User Login Failed");
        }
    }

    @PostMapping("/logout")
    public ResponseEntity<String> logoutUser(@RequestHeader("Authorization") String authorizationHeader) {
        try {
            authService.logoutUser(authorizationHeader);
            return ResponseEntity.ok().body("User Logged Out Successfully");
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("User Log Out Failed: " + e);
        }
    }

    @PostMapping("/forgot-password")
    public ResponseEntity<String> forgotPassword(@RequestParam String email) {
        authService.sendResetToken(email);
        return ResponseEntity.ok().body("Password Reset Email Sent");
    }

    @PostMapping("/reset-password")
    public ResponseEntity<String> resetPassword(@RequestParam String token, @RequestParam String newPassword) {
        try {
            authService.resetPassword(token, newPassword);
            return ResponseEntity.ok().body("Successfully Changed Password");
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("Failed To Change Password: " + e);
        }
    }

    @PostMapping("/refresh-token")
    public ResponseEntity<?> refreshToken(@RequestHeader("RefreshToken") String token) {

        if (!jwtService.isTokenExpired(token) && !jwtService.isTokenBlacklisted(token)) {
            return ResponseEntity.ok().header("Authorization", "Bearer " + jwtService.generateToken(new HashMap<>(), userService.getUserByEmail(jwtService.extractEmail(token)))).body("User Logged In Successfully");
        } else {
            return ResponseEntity.badRequest().body("Invalid refresh token");
        }
    }
}
