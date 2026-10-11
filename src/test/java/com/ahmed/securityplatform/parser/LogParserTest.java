package com.ahmed.securityplatform.parser;

import com.ahmed.securityplatform.model.SecurityEvent;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

public class LogParserTest {

    @Test
    void shouldParseLog() {
        String log = "2026-10-02 10:01:22 | 192.168.1.50 | SSH | LOGIN_SUCCESS | admin";
        SecurityEvent result = LogParser.parseLine(log);
        assertNotNull(result);
        assertEquals(
                LocalDateTime.of(2026, 10, 2, 10, 1, 22),
                result.getTimestamp()
        );
        assertEquals("192.168.1.50", result.getSourceIp());
        assertEquals("SSH", result.getService());
        assertEquals("LOGIN_SUCCESS", result.getEventType());
        assertEquals("admin", result.getUsername());
        assertEquals("AUTHENTICATION", result.getSourceType());
        assertEquals("SUCCESS", result.getResult());
    }

    @Test
    void shouldParseLoginFailure() {
        String log = "2026-10-02 10:01:24 | 192.168.1.50 | SSH | LOGIN_FAILED | admin";
        SecurityEvent result = LogParser.parseLine(log);
        assertNotNull(result);
        assertEquals("LOGIN_FAILED", result.getEventType());
        assertEquals("FAILURE", result.getResult());
    }

    @Test
    void malformedFieldCount() {
        String log = "2026-10-02 10:01:24 | 192.168.1.50 | SSH | LOGIN_FAILED";
        SecurityEvent result = LogParser.parseLine(log);
        assertNull(result);
    }

    @Test
    void invalidTimeStamp() {
        String log = "NOT_A_DATE | 192.168.1.50 | SSH | LOGIN_FAILED | admin";
        SecurityEvent result = LogParser.parseLine(log);
        assertNull(result);
    }

    @Test
    void shouldParseMultipleLogsAndSkipInvalidLogs() {
        List<String> logs = new ArrayList<>();
        logs.add("2026-10-02 10:01:22 | 192.168.1.50 | SSH | LOGIN_SUCCESS | admin");
        logs.add("NOT_A_DATE | 192.168.1.50 | SSH | LOGIN_FAILED | admin");
        logs.add("2026-10-02 10:01:21 | 192.168.1.53 | SSH | LOGIN_SUCCESS | ahmed");
        List<SecurityEvent> events = LogParser.parseLogs(logs);
        assertEquals(2, events.size());
    }

    @Test
    void shouldReturnNullForForEmptyLog() {
        String log = "";
        SecurityEvent result = LogParser.parseLine(log);

        assertNull(result);
    }

    @Test
    void shouldReturnNullForNullLog() {
        String log = null;
        SecurityEvent result = LogParser.parseLine(log);

        assertNull(result);
    }
}
