package com.ahmed.securityplatform.detection;

import com.ahmed.securityplatform.analyzer.EventAnalyzer;
import com.ahmed.securityplatform.model.SecurityEvent;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class DetectionEngine {
    public Map<String, Integer> detectBruteForceAttempts(List<SecurityEvent> events, int threshold) {

        if (threshold <= 0 ) {
            throw new IllegalArgumentException(
                    "Threshold must be greater than zero"
            );
        }
        if (events == null || events.isEmpty()) {
            return Collections.emptyMap();
        }
        EventAnalyzer eventAnalyzer = new EventAnalyzer();
        Map <String, Integer> failedEventsByIp =  eventAnalyzer.countFailedEventsByIp(events);

        Map<String, Integer> detectedIps = new HashMap<>();

        for (String ip : failedEventsByIp.keySet()){
            if(failedEventsByIp.get(ip) >= threshold){
                detectedIps.put(ip, failedEventsByIp.get(ip));
            }
        }
        return detectedIps;
    }
}
