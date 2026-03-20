package com.gautam.security.demo;

import org.springframework.security.access.prepost.PostAuthorize;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class GreetingsController {

    @GetMapping("/hello")
    public String sayHello() {
        return "Hello World";
    }

    @PreAuthorize("hasRole('USER')")
    // Checks authorization before the method executes.
    // Only a logged-in user having role USER can access this endpoint.
    @GetMapping("/user")
    public String sayUser() {
        return "Hello User";
    }

    @PreAuthorize("hasRole('ADMIN')")
    // Checks authorization before the method executes.
    // Only a logged-in user having role ADMIN can access this endpoint.
    @GetMapping("/admin")
    public String sayAdmin() {
        return "Hello Admin";
    }

    @PostAuthorize("hasRole('ADMIN')")
    // Checks authorization after the method executes.
    // First the method runs, then Spring Security checks whether
    // the logged-in user has role ADMIN before returning the result.
    // If the user does not have ADMIN role, access is denied even though
    // the method has already executed.
    @GetMapping("/after-admin")
    public String afterAdminCheck() {
        return "This is checked after method execution";
    }
}