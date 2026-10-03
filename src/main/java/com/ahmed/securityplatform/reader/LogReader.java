package com.ahmed.securityplatform.reader;


import java.util.List;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
public class LogReader {

    public List<String> readLogs(String path) throws IOException{
        Path filepath = Paths.get(path);

      if (!Files.exists(filepath)){
          throw new IllegalArgumentException("The file dose not exist: " + path);
      }
      List<String> logs = Files.readAllLines(filepath);

      if (logs.isEmpty()){
          throw new IllegalArgumentException("Log file is empty: " + path);
      }
      return logs;
    }
}
