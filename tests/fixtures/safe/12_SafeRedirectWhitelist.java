package com.example.safe;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.view.RedirectView;
import java.io.IOException;
import java.util.Set;

@RestController
@RequestMapping("/safe/redirect")
public class SafeRedirectController {
    private static final Set<String> ALLOWED_REDIRECTS = Set.of("https://app.example.com/home", "/dashboard");

    @GetMapping("/out")
    public void redirectUser(@RequestParam("url") String url, HttpServletResponse response) throws IOException {
        if (ALLOWED_REDIRECTS.contains(url)) {
            response.sendRedirect(url);
        } else {
            response.sendRedirect("/dashboard");
        }
    }

    @GetMapping("/spring")
    public RedirectView springRedirect() {
        return new RedirectView("/welcome"); // Fixed relative destination
    }

    @GetMapping("/string")
    public String stringRedirect() {
        return "redirect:/login"; // Hardcoded relative route
    }
}
