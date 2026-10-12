package com.ahmed.securityplatform.detection;

import com.ahmed.securityplatform.analyzer.EventAnalyzer;
import com.ahmed.securityplatform.model.SecurityEvent;
import com.ahmed.securityplatform.parser.LogParser;
import com.ahmed.securityplatform.reader.LogReader;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;


public class DetectionEngineTest {
    @Test
    public void shouldDetectBruteForceAttack() throws IOException {
        LogReader logReader = new LogReader();
        List<String> logs = logReader.readLogs("data/logs/authentication.log");
        List<SecurityEvent> events = LogParser.parseLogs(logs);

        DetectionEngine detectionEngine = new DetectionEngine();
        Map<String, Integer> result = detectionEngine.detectBruteForceAttempts(events, 3);

        assertTrue(result.containsKey("192.168.1.50"));
        assertEquals(3, result.get("192.168.1.50"));
    }
}

