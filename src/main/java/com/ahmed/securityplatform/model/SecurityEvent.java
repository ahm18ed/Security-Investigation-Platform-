package com.ahmed.securityplatform.model;


import java.time.LocalDateTime;

public class SecurityEvent {
    private Long eventId;
    private LocalDateTime timestamp;
    private String sourceIp;
    private String service;
    private String eventType;
    private String username;
    private String result;
    private String rawLog;

    private SecurityEvent() {}

    public SecurityEvent(Long eventId, LocalDateTime timestamp, String sourceIp, String service,
                         String eventType, String username, String result, String rawLog){
        this.eventId = eventId;
        this.timestamp = timestamp;
        this.sourceIp = sourceIp;
        this.service = service;
        this.eventType = eventType;
        this.username = username;
        this.result = result;
        this.rawLog = rawLog;
    }
    public Long getEventId() { return eventId; }
    public void setEventId(Long eventId) { this.eventId = eventId; }

    public LocalDateTime getTimestamp() { return timestamp; }
    public void setTimestamp(LocalDateTime timestamp) { this.timestamp = timestamp; }

    public String getSourceIp() { return sourceIp; }
    public void setSourceIp(String sourceIp) { this.sourceIp = sourceIp; }

    public String getService() { return service; }
    public void setService(String service) { this.service = service; }

    public String getEventType() { return eventType; }
    public void setEventType(String eventType) { this.eventType = eventType; }

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public String getResult() { return result; }
    public void setResult(String result) { this.result = result; }

    public String getRawLog() { return rawLog; }
    public void setRawLog(String rawLog) { this.rawLog = rawLog; }

}
