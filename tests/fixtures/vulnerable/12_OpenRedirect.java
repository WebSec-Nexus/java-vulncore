package com.example.vulnerable;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.view.RedirectView;
import java.io.IOException;

@RestController
@RequestMapping("/redirect")
public class OpenRedirectController {
    @GetMapping("/out")
    public void redirectUser(@RequestParam("url") String url, HttpServletResponse response) throws IOException {
        response.sendRedirect(url); // JAVA-SEC-012 Finding
    }

    @GetMapping("/spring")
    public RedirectView springRedirect(@RequestParam("next") String next) {
        return new RedirectView(next); // JAVA-SEC-012 Finding
    }

    @GetMapping("/string")
    public String stringRedirect(@RequestParam("goto") String target) {
        return "redirect:" + target; // JAVA-SEC-012 Finding
    }
}
