package com.ahmed.securityplatform.reader;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;
public class LogReaderTest {
    @Test
    void shouldReturnValidLogs() throws IOException {
        String path = "data/logs/authentication.log";
        LogReader reader = new LogReader();

        List<String> logs = reader.readLogs(path);

        assertEquals("2026-10-07 09:01:22 | 192.168.1.50 | SSH | LOGIN_FAILED | admin", logs.getFirst().trim());
    }
    @Test
    void shouldHandleMissingFile() throws IOException {
        String path = "data/logs/authenticationmissing.log";
        LogReader reader = new LogReader();

        IllegalArgumentException thrown = assertThrows(IllegalArgumentException.class, () -> {
            reader.readLogs(path);
        });

        assertEquals("The file dose not exist: " + path, thrown.getMessage());
    }
    @Test
    void shouldHandleEmptyFile() throws IOException {
        String path = "data/logs/empty.log";
        LogReader reader = new LogReader();

        IllegalArgumentException thrown = assertThrows(IllegalArgumentException.class, () -> {
            reader.readLogs(path);
        });

        assertEquals("Log file is empty: " + path, thrown.getMessage());
    }

}
