package com.selin.identity.service;

import com.selin.identity.dto.LoginRequest;
import com.selin.identity.dto.LoginResponse;
import com.selin.identity.dto.RegisterRequest;
import com.selin.identity.dto.RegisterResponse;
import com.selin.identity.security.JwtService;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.stereotype.Service;
import com.selin.identity.entity.User;
import com.selin.identity.repository.UserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;


@Service
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;


    public AuthService(AuthenticationManager authenticationManager,
                       JwtService jwtService,UserRepository userRepository,PasswordEncoder passwordEncoder) {
        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    public LoginResponse login(LoginRequest request) {

        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getUsername(),
                        request.getPassword()
                )
        );

        String token = jwtService.generateToken(request.getUsername());
        return new LoginResponse(token);
    }

    public RegisterResponse register(RegisterRequest request) {

    if (userRepository.existsByUsername(request.getUsername())) {
        throw new RuntimeException("Username already exists");
    }

    User user = new User();
    user.setUsername(request.getUsername());
    user.setPassword(
            passwordEncoder.encode(request.getPassword())
    );
    user.setRole("ROLE_USER");

    userRepository.save(user);

    return new RegisterResponse("User registered successfully");
}

}
