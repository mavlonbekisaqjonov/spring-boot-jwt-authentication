package com.authentication.controller;

import com.authentication.model.User;
import com.authentication.service.UserService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/admin")
@RequiredArgsConstructor
public class AdminController {

    private final UserService userService;

    @GetMapping("/profile")
    public ResponseEntity<String> getAdminProfile(@RequestHeader("Authorization") String authorizationHeader) {
        try {
            User user = userService.getUserProfile(authorizationHeader);
            user.setPassword("****");
            return ResponseEntity.ok().body(user.toString());
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("Failed To Get User Profile: " + e);
        }
    }
}