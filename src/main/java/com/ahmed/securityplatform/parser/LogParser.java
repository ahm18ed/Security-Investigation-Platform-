package com.ahmed.securityplatform.parser;

import com.ahmed.securityplatform.model.SecurityEvent;


import java.time.DateTimeException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.regex.*;

public class LogParser {
   private static final DateTimeFormatter TIMESTAMP_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

   public static SecurityEvent parseLine(String rawLog){
       if (rawLog == null || rawLog.isBlank()){
           return null;
       }

       String[] fields = rawLog.split("\\|", -1);

       if (fields.length != 5){
           return null;
       }

       String timestampStr = fields[0].trim();
       String ip = fields[1].trim();
       String service = fields[2].trim();
       String state = fields[3].trim();
       String username = fields[4].trim();

       LocalDateTime timestamp;
       try{
           timestamp = LocalDateTime.parse(timestampStr, TIMESTAMP_FORMAT);
       } catch (DateTimeException e){
           return null;
       }

       String eventId = UUID.randomUUID().toString();

       String sourceType = "AUTHENTICATION";

       String result = deriveResult(state);

       return new SecurityEvent(
           eventId,
           timestamp,
           ip,
           sourceType,
           service,
           state,
           username,
           result,
           rawLog
       );
   }


    private static String deriveResult(String state){
       return switch (state.toUpperCase()){
           case "LOGIN_SUCCESS" -> "SUCCESS";
           case "LOGIN_FAILED" -> "FAILURE";
           default -> "UNKNOWN";
       };
    }

    public static List<SecurityEvent> parseLogs(List<String> logs){
        List<SecurityEvent> logEvents = new ArrayList<>();
        for (String log : logs) {
            SecurityEvent event = parseLine(log);
            if (event != null) {
                logEvents.add(event);
            }
        }
       return logEvents;
    }
}