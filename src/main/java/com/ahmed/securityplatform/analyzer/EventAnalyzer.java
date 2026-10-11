package com.ahmed.securityplatform.analyzer;

import com.ahmed.securityplatform.model.SecurityEvent;

import java.util.*;

public class EventAnalyzer {
    public int getTotalEvents(List<SecurityEvent> events) {
        if (events == null){
            return 0;
        }
        return events.size();
    }

    public int countSuccessfulEvents(List<SecurityEvent> events) {
        if (events == null || events.isEmpty()) {
            return 0;
        }
        int count = 0;
        for (SecurityEvent event : events){
            if ("SUCCESS".equals(event.getResult())){
                count++;
            }
        }
        return count;
    }

    public int countFailedEvents(List<SecurityEvent> events) {
        if (events == null || events.isEmpty()) {
            return 0;
        }
        int count = 0;
        for (SecurityEvent event : events) {
            if ("FAILURE".equals(event.getResult())){
                count++;
            }

        }
        return count;
    }

    public List<SecurityEvent> findEventsByIp(List<SecurityEvent> events, String ip) {
        if (events == null || events.isEmpty()) {
            return Collections.emptyList();
        }
        List<SecurityEvent> foundEvents = new ArrayList<>();

        for (SecurityEvent event : events) {
            if (Objects.equals(ip, event.getSourceIp())) {
                foundEvents.add(event);
            }
        }
        return foundEvents;
    }

    public List<SecurityEvent> findEventsByUsername(List<SecurityEvent> events, String username) {
        if (events == null || events.isEmpty()) {
            return Collections.emptyList();
        }

        List<SecurityEvent> foundEvents = new ArrayList<>();

        for (SecurityEvent event : events) {
            if (Objects.equals(username, event.getUsername())) {
                foundEvents.add(event);
            }
        }
        return foundEvents;
    }

    public Map<String, Integer> countEventsByIp(List<SecurityEvent> events) {
        if (events == null || events.isEmpty()) {
            return Collections.emptyMap();
        }
        Map<String, Integer> ipCounts = new HashMap<>();

        for (SecurityEvent event : events) {
            if (event == null || event.getSourceIp() == null) {
                continue;
            }

            String ip = event.getSourceIp();

            ipCounts.put(ip, ipCounts.getOrDefault(ip, 0) + 1);
        }
        return ipCounts;
    }

    public Map<String, Integer> countEventsByUsername(List<SecurityEvent> events) {
        if (events == null || events.isEmpty()) {
            return Collections.emptyMap();
        }
        Map<String, Integer> usersCounts = new HashMap<>();

        for (SecurityEvent event : events) {
            if (event == null || event.getUsername() == null) {
                continue;
            }
            String username = event.getUsername();

            usersCounts.put(username, usersCounts.getOrDefault(username, 0) + 1);
        }
        return usersCounts;
    }

    public List<SecurityEvent> findFailedEvents(List<SecurityEvent> events) {
        if (events == null || events.isEmpty()) {
            return Collections.emptyList();
        }

        List<SecurityEvent> foundFailedEvents = new ArrayList<>();

        for (SecurityEvent event : events) {
            if ("FAILURE".equals(event.getResult())) {
                foundFailedEvents.add(event);
            }
        }
        return foundFailedEvents;
    }

    public Set<String> getUniqueSourceIps (List<SecurityEvent> events) {
        if (events == null || events.isEmpty()) {
            return Collections.emptySet();
        }
        Set<String> uniqueIps = new HashSet<>();

        for (SecurityEvent event : events) {
            if (event == null || event.getSourceIp() == null) {
                continue;
            }
            uniqueIps.add(event.getSourceIp());
        }
        return uniqueIps;
    }

    public Map<String, Integer> countFailedEventsByIp(List<SecurityEvent> events) {
        if (events == null || events.isEmpty()){
            return Collections.emptyMap();
        }
        Map<String, Integer> failedEventsByIp = new HashMap<>();
        for (SecurityEvent event : events){
            if (event == null || event.getSourceIp() == null) {
                continue;
            }

            if ("FAILURE".equals(event.getResult())) {
                String ip = event.getSourceIp();
                failedEventsByIp.put(ip, failedEventsByIp.getOrDefault(ip, 0) + 1);
            }
        }
        return failedEventsByIp;
    }

    public String getMostActiveIp (List<SecurityEvent> events) {
        if (events == null || events.isEmpty()) {
            return null;
        }

        Map<String, Integer> eventCounts = countEventsByIp(events);

        int max = Integer.MIN_VALUE;
        String mostActiveIp = null;
        for (String ip : eventCounts.keySet()) {
            if ( eventCounts.get(ip) > max) {
                max = eventCounts.get(ip);
                mostActiveIp = ip;
            }
        }
        return mostActiveIp;
    }
}
