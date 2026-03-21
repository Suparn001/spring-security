package com.gautam.security.demo;

import com.gautam.security.demo.jwt.JwtUtils;
import com.gautam.security.demo.jwt.LoginRequest;
import com.gautam.security.demo.jwt.LoginResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PostAuthorize;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api")
public class GreetingsController {

    @Autowired
    private JwtUtils jwtUtils;

    @Autowired
    private AuthenticationManager authenticationManager;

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

    @PostMapping("/signin")
    public ResponseEntity<?> authenticateUser(@RequestBody LoginRequest loginRequest) {
        Authentication authentication;
        try {
            authentication = authenticationManager
                    .authenticate(new UsernamePasswordAuthenticationToken(loginRequest.getUsername(), loginRequest.getPassword()));
        } catch (AuthenticationException exception) {
            Map<String, Object> map = new HashMap<>();
            map.put("message", "Bad credentials");
            map.put("status", false);
            return new ResponseEntity<Object>(map, HttpStatus.NOT_FOUND);
        }

        SecurityContextHolder.getContext().setAuthentication(authentication);

        UserDetails userDetails = (UserDetails) authentication.getPrincipal();

        String jwtToken = jwtUtils.generateTokenFromUsername(userDetails);

        List<String> roles = userDetails.getAuthorities().stream()
                .map(item -> item.getAuthority())
                .collect(Collectors.toList());

        LoginResponse response = new LoginResponse(userDetails.getUsername(), roles, jwtToken);

        return ResponseEntity.ok(response);
    }


}