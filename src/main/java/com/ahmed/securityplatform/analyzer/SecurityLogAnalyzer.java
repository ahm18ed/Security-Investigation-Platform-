package com.ahmed.securityplatform.analyzer;

import com.ahmed.securityplatform.model.SecurityEvent;
import com.ahmed.securityplatform.parser.LogParser;
import com.ahmed.securityplatform.reader.LogReader;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.List;
import java.util.Map;

@Component
public class SecurityLogAnalyzer {
    public void analyze(String path) throws IOException {
        LogReader logReader = new LogReader();
        List<String> logs = logReader.readLogs(path);

        List<SecurityEvent> events = LogParser.parseLogs(logs);

        EventAnalyzer eventsAnalyzer = new EventAnalyzer();

        int totalEvents = eventsAnalyzer.getTotalEvents(events);
        int successfulEvents = eventsAnalyzer.countSuccessfulEvents(events);
        int failedEvents = eventsAnalyzer.countFailedEvents(events);
        int uniqueSourceIps = eventsAnalyzer.getUniqueSourceIps(events).size();
        Map<String, Integer> eventByIp = eventsAnalyzer.countEventsByIp(events);
        Map<String, Integer> failedEventsByIp = eventsAnalyzer.countFailedEventsByIp(events);
        String mostActiveIp = eventsAnalyzer.getMostActiveIp(events);

        System.out.println("===== Security Log Analysis =====");
        System.out.println("Total events: " + totalEvents);
        System.out.println("Successful events: " + successfulEvents );
        System.out.println("Failed events: " + failedEvents);
        System.out.println("Unique source IPs: " + uniqueSourceIps );

        System.out.println("Events by IP: ");
        for (String ip : eventByIp.keySet()) {
            System.out.println(ip +" -> " + eventByIp.get(ip));
        }

        System.out.println("Failed Events by IP: ");
        for (String ip : failedEventsByIp.keySet()) {
            System.out.println(ip + " -> " + failedEventsByIp.get(ip));
        }
        if (mostActiveIp != null) {
            System.out.println("Most Active IP: " + mostActiveIp);
            System.out.println("Event Count: " + eventByIp.get(mostActiveIp));
        }else {
            System.out.println("Most Active Ip : No vaild IPs found");
        }
    }
}
