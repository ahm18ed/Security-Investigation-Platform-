# Security Investigation & Response Platform

A Java-based security log analysis application that reads authentication logs, parses security events, and generates a summary to help identify patterns in authentication activity.

## Current Features

- **Log Reading:** Reads authentication logs from a file.
- **Log Parsing:** Converts raw log lines into structured security events.
- **Input Validation:** Skips malformed log entries and invalid timestamps.
- **Event Statistics:** Counts total events, successful logins, and failed logins.
- **IP Analysis:** Counts events and failed authentication attempts by source IP address.
- **Username Analysis:** Counts events by username.
- **Unique IP Identification:** Identifies unique source IP addresses.
- **Most Active IP:** Identifies the source IP with the highest number of events.
- **Error Handling:** Handles missing and empty log files.
- **Unit Testing:** Uses automated tests to verify log reading, parsing, and event analysis.

## Technologies Used

- Java 21
- Spring Boot
- Maven
- JUnit 5
- Git

## Project Structure

```text
security-investigation-platform/
├── data/
│   └── logs/
│       ├── authentication.log
│       └── empty.log
├── src/
│   ├── main/
│   │   └── java/com/ahmed/securityplatform/
│   │       ├── SecurityInvestigationPlatformApplication.java
│   │       ├── analyzer/
│   │       ├── model/
│   │       ├── parser/
│   │       └── reader/
│   └── test/
│       └── java/
├── pom.xml
└── README.md
```

## Requirements

Before running the application, ensure you have:

- Java Development Kit (JDK) 21
- Apache Maven
- Git (optional, for version control)

Verify your Java installation:

```bash
java -version
```

Verify Maven:

```bash
mvn -version
```

## Authentication Log Format

The application currently supports the following five-field format:

```text
timestamp | IP address | service | state | username
```

Example:

```text
2026-10-07 09:01:22 | 192.168.1.50 | SSH | LOGIN_FAILED | admin
2026-10-07 09:01:24 | 192.168.1.50 | SSH | LOGIN_FAILED | admin
2026-10-07 09:01:31 | 192.168.1.50 | SSH | LOGIN_SUCCESS | admin
2026-10-07 09:03:12 | 192.168.1.25 | SSH | LOGIN_SUCCESS | ahmed
```

Save the log file at:

```text
data/logs/authentication.log
```

The timestamp format is `yyyy-MM-dd HH:mm:ss`.

Supported authentication states include:

- `LOGIN_SUCCESS`
- `LOGIN_FAILED`

These are mapped to the results `SUCCESS` and `FAILURE`, respectively.

## Running the Application

Clone or open the project, then navigate to the project root directory containing `pom.xml`.

Run the application using Maven:

```bash
mvn spring-boot:run
```

The application reads `data/logs/authentication.log` and prints a summary to the console.

Example output:

```text
===== Security Log Analysis =====
Total events: 8
Successful events: 4
Failed events: 4
Unique source IPs: 3

Events by IP:
192.168.1.25 -> 2
192.168.1.50 -> 4
192.168.1.72 -> 2

Failed Events by IP:
192.168.1.50 -> 3
192.168.1.72 -> 1

Most Active IP: 192.168.1.50
Event Count: 4
```

The output depends on the contents of the log file.

## Running Tests

Run the automated test suite:

```bash
mvn test
```

The tests cover log parsing, invalid input handling, event statistics, IP-based analysis, and log reader error handling.

## Current Limitations

- Authentication logs are the current input source.
- The application analyzes logs locally from a file.
- Detection rules, incident management, and response actions are not yet implemented.
- There is currently no database-backed event storage or dashboard.
- AI-based investigation is planned for a later phase.

## Future Development

Planned development includes:

1. Security detection rules, starting with brute-force login detection.
2. Risk scoring and severity classification.
3. Correlation of related security events.
4. REST APIs and database integration.
5. AI-assisted security investigation.
6. Docker and DevSecOps integration.
7. Security analyst dashboard and response workflows.

## Project Goal

The long-term goal is to develop a security investigation and response platform that helps analysts analyze security logs, detect suspicious behavior, investigate incidents, assess risk, and make informed response decisions.

---

**Project Status:** Phase 1 — Basic Security Log Analyzer