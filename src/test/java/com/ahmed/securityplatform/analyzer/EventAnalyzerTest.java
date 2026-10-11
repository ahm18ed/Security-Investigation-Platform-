package com.ahmed.securityplatform.analyzer;

import com.ahmed.securityplatform.model.SecurityEvent;
import com.ahmed.securityplatform.parser.LogParser;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class EventAnalyzerTest {
    @Test
    void shouldReturnTotalNumberOfEvents() {
        EventAnalyzer eventAnalyzer = new EventAnalyzer();

        List<String> logs = new ArrayList<>();
        logs.add("2026-10-02 10:01:22 | 192.168.1.50 | SSH | LOGIN_FAILED | admin");
        logs.add("2026-10-02 10:02:05 | 192.168.1.50 | SSH | LOGIN_SUCCESS | ahmed");
        logs.add("2026-10-02 10:05:40 | 192.168.1.72 | HTTP | LOGIN_SUCCESS | user123");

        List<SecurityEvent> events = LogParser.parseLogs(logs);
        assertEquals(3, events.size());
        int result = eventAnalyzer.getTotalEvents(events);
        assertEquals(3, result);
    }
    //
    @Test
    void shouldReturnNumberOfSuccessEvents() {
        EventAnalyzer eventAnalyzer = new EventAnalyzer();

        List<String> logs = new ArrayList<>();
        logs.add("2026-10-02 10:01:22 | 192.168.1.50 | SSH | LOGIN_FAILED | admin");
        logs.add("2026-10-02 10:02:05 | 192.168.1.50 | SSH | LOGIN_SUCCESS | ahmed");
        logs.add("2026-10-02 10:05:40 | 192.168.1.72 | HTTP | LOGIN_SUCCESS | user123");
        List<SecurityEvent> events = LogParser.parseLogs(logs);
        assertEquals(3, events.size());
        int result = eventAnalyzer.countSuccessfulEvents(events);
        assertEquals(2, result);
    }
    @Test
    void shouldCountNumberOfFailedEvents() {
        EventAnalyzer eventAnalyzer = new EventAnalyzer();

        List<String> logs = new ArrayList<>();
        logs.add("2026-10-02 10:01:22 | 192.168.1.50 | SSH | LOGIN_FAILED | admin");
        logs.add("2026-10-02 10:02:05 | 192.168.1.50 | SSH | LOGIN_SUCCESS | ahmed");
        logs.add("2026-10-02 10:05:40 | 192.168.1.72 | HTTP | LOGIN_SUCCESS | user123");
        List<SecurityEvent> events = LogParser.parseLogs(logs);
        assertEquals(3, events.size());
        int result = eventAnalyzer.countFailedEvents(events);
        assertEquals(1, result);
    }

    @Test
    void shouldReturnEventByIp() {
        EventAnalyzer eventAnalyzer = new EventAnalyzer();
        List<String> logs = new ArrayList<>();
        logs.add("2026-10-02 10:01:22 | 192.168.1.50 | SSH | LOGIN_FAILED | admin");
        logs.add("2026-10-02 10:02:05 | 192.168.1.50 | SSH | LOGIN_SUCCESS | ahmed");
        logs.add("2026-10-02 10:05:40 | 192.168.1.72 | HTTP | LOGIN_SUCCESS | user123");
        List<SecurityEvent> events = LogParser.parseLogs(logs);
        List<SecurityEvent> result = eventAnalyzer.findEventsByIp(events, "192.168.1.50");

        assertEquals(2, result.size());
    }

    @Test
    void shouldFindEventsByUsername() {
        EventAnalyzer eventAnalyzer = new EventAnalyzer();
        List<String> logs = new ArrayList<>();
        logs.add("2026-10-02 10:01:22 | 192.168.1.50 | SSH | LOGIN_FAILED | admin");
        logs.add("2026-10-02 10:02:05 | 192.168.1.50 | SSH | LOGIN_SUCCESS | admin");
        logs.add("2026-10-02 10:05:40 | 192.168.1.72 | HTTP | LOGIN_SUCCESS | user123");
        List<SecurityEvent> events = LogParser.parseLogs(logs);
        List<SecurityEvent> result = eventAnalyzer.findEventsByUsername(events, "admin");

        assertEquals(2, result.size());
    }

    @Test
    void shouldCountNumberOfEventsByIp() {
        EventAnalyzer eventAnalyzer = new EventAnalyzer();
        List<String> logs = new ArrayList<>();
        logs.add("2026-10-02 10:01:22 | 192.168.1.50 | SSH | LOGIN_FAILED | admin");
        logs.add("2026-10-02 10:02:05 | 192.168.1.50 | SSH | LOGIN_SUCCESS | admin");
        logs.add("2026-10-02 10:05:40 | 192.168.1.72 | HTTP | LOGIN_SUCCESS | user123");
        List<SecurityEvent> events = LogParser.parseLogs(logs);
        assertNotNull(events);

        Map<String, Integer> result = eventAnalyzer.countEventsByIp(events);
        assertEquals(2, result.get("192.168.1.50"));
        assertEquals(1, result.get("192.168.1.72"));
    }

    @Test
    void shouldCountEventsByUsername() {
        EventAnalyzer eventAnalyzer = new EventAnalyzer();
        List<String> logs = new ArrayList<>();
        logs.add("2026-10-02 10:01:22 | 192.168.1.50 | SSH | LOGIN_FAILED | admin");
        logs.add("2026-10-02 10:02:05 | 192.168.1.50 | SSH | LOGIN_SUCCESS | admin");
        logs.add("2026-10-02 10:05:40 | 192.168.1.72 | HTTP | LOGIN_SUCCESS | user123");
        List<SecurityEvent> events = LogParser.parseLogs(logs);
        assertNotNull(events);

        Map<String, Integer> result = eventAnalyzer.countEventsByUsername(events);
        assertEquals(2, result.get("admin"));
        assertEquals(1, result.get("user123"));
    }

    @Test
    void shouldReturnFailedEvents() {
        EventAnalyzer eventAnalyzer = new EventAnalyzer();
        List<String> logs = new ArrayList<>();
        logs.add("2026-10-02 10:01:22 | 192.168.1.50 | SSH | LOGIN_FAILED | admin");
        logs.add("2026-10-02 10:02:05 | 192.168.1.50 | SSH | LOGIN_SUCCESS | admin");
        logs.add("2026-10-02 10:05:40 | 192.168.1.72 | HTTP | LOGIN_SUCCESS | user123");
        List<SecurityEvent> events = LogParser.parseLogs(logs);
        List<SecurityEvent> result = eventAnalyzer.findFailedEvents(events);

        assertEquals(1, result.size());
        assertEquals("192.168.1.50", result.getFirst().getSourceIp());
        assertEquals("SSH", result.getFirst().getService());
        assertEquals("admin", result.getFirst().getUsername());
    }

    @Test
    void shouldReturnUniqueSourceIps() {
        EventAnalyzer eventAnalyzer = new EventAnalyzer();
        List<String> logs = new ArrayList<>();
        logs.add("2026-10-02 10:01:22 | 192.168.1.50 | SSH | LOGIN_FAILED | admin");
        logs.add("2026-10-02 10:02:05 | 192.168.1.50 | SSH | LOGIN_SUCCESS | admin");
        logs.add("2026-10-02 10:05:40 | 192.168.1.72 | HTTP | LOGIN_SUCCESS | user123");
        List<SecurityEvent> events = LogParser.parseLogs(logs);
        Set<String> ips = eventAnalyzer.getUniqueSourceIps(events);

        assertEquals(2, ips.size());
        assertTrue(ips.contains("192.168.1.50"));
        assertTrue(ips.contains("192.168.1.72"));
    }

    @Test
    void shouldReturnFailedEventsByIp() {
        EventAnalyzer eventAnalyzer = new EventAnalyzer();
        List<String> logs = new ArrayList<>();
        logs.add("2026-10-02 10:01:22 | 192.168.1.50 | SSH | LOGIN_FAILED | admin");
        logs.add("2026-10-02 10:02:05 | 192.168.1.50 | SSH | LOGIN_FAILED | admin");
        logs.add("2026-10-02 10:05:40 | 192.168.1.72 | HTTP | LOGIN_SUCCESS | user123");
        List<SecurityEvent> events = LogParser.parseLogs(logs);
        Map<String, Integer> result = eventAnalyzer.countFailedEventsByIp(events);

        assertEquals(1, result.size());
        assertEquals(2, result.get("192.168.1.50"));
        assertNull(result.get("192.168.1.72"));
    }

    @Test
    void shouldReturnTheMostActiveIp() {
        EventAnalyzer eventAnalyzer = new EventAnalyzer();
        List<String> logs = new ArrayList<>();
        logs.add("2026-10-02 10:01:22 | 192.168.1.50 | SSH | LOGIN_FAILED | admin");
        logs.add("2026-10-02 10:02:05 | 192.168.1.50 | SSH | LOGIN_FAILED | admin");
        logs.add("2026-10-02 10:05:40 | 192.168.1.72 | HTTP | LOGIN_SUCCESS | user123");

        List<SecurityEvent> events = LogParser.parseLogs(logs);
        String result = eventAnalyzer.getMostActiveIp(events);

        assertEquals("192.168.1.50", result);
    }
}
