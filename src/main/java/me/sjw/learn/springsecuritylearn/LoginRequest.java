package me.sjw.learn.springsecuritylearn;

import lombok.Data;

@Data
public class LoginRequest {
    private String username;
    private String password;
}
