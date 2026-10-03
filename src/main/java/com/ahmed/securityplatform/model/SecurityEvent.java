package com.ahmed.securityplatform.model;

import java.time.Instant;
import java.time.LocalDateTime;

public class SecurityEvent {
    private final String eventId;
    private final LocalDateTime timestamp;
    private final String sourceIp;
    private final String sourceType;
    private final String service;
    private final String eventType;
    private final String username;
    private final String result;
    private final String rawLog;


    public SecurityEvent(String eventId, LocalDateTime timestamp, String sourceIp, String sourceType, String service,
                         String eventType, String username, String result, String rawLog){
        this.eventId = eventId;
        this.timestamp = timestamp;
        this.sourceIp = sourceIp;
        this.sourceType = sourceType;
        this.service = service;
        this.eventType = eventType;
        this.username = username;
        this.result = result;
        this.rawLog = rawLog;
    }
    public String getEventId() { return eventId; }

    public LocalDateTime getTimestamp() { return timestamp; }

    public String getSourceIp() { return sourceIp; }

    public String getSourceType() { return sourceType; }

    public String getService() { return service; }

    public String getEventType() { return eventType; }

    public String getUsername() { return username; }

    public String getResult() { return result; }

    public String getRawLog() { return rawLog; }
}
