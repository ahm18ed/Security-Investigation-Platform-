package com.ahmed.securityplatform;

import com.ahmed.securityplatform.analyzer.SecurityLogAnalyzer;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

import java.io.IOException;

@SpringBootApplication
public class SecurityInvestigationPlatformApplication implements CommandLineRunner {
    private final SecurityLogAnalyzer securityLogAnalyzer;
    public SecurityInvestigationPlatformApplication(SecurityLogAnalyzer securityLogAnalyzer) {
        this.securityLogAnalyzer = securityLogAnalyzer;
    }
    public static void main(String[] args) {
        SpringApplication.run(SecurityInvestigationPlatformApplication.class, args);
    }

    @Override
    public void run (String... args) throws IOException {
        securityLogAnalyzer.analyze("data/logs/authentication.log");
    }
}
