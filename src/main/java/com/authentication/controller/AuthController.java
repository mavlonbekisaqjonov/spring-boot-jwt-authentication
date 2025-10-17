package com.authentication.controller;

import com.authentication.model.Role;
import com.authentication.model.User;
import com.authentication.service.AuthService;
import com.authentication.service.JwtService;
import lombok.RequiredArgsConstructor;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    @PostMapping("/register")
    public ResponseEntity<String> registerUser(@RequestBody User user) {
        user.setName(user.getName());
        user.setEmail(user.getEmail());
        user.setPassword(passwordEncoder.encode(user.getPassword()));
        user.setRole(Role.USER);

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
            return ResponseEntity.ok().header("Authorization", "Bearer " + jwtService.generateToken(new HashMap<>(), savedUser)).body("User Logged In Successfully");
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
}
