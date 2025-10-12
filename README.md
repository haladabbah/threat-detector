#  Threat Detection Simulator

A real-time security event monitoring system built with Go, PostgreSQL, and Docker that detects suspicious patterns and provides a REST API for historical analysis.

## What It Does

This system simulates a security monitoring platform that:
- Generates realistic security events (logins, file access, etc.)
- Analyzes events in real-time using pattern recognition
- Detects threats and generates alerts
- Stores all data in PostgreSQL for persistence
- Provides a REST API to query historical events and alerts

## Features

- **Brute Force Detection**: Detects 5+ failed login attempts in 2 minutes
- **Privilege Escalation Detection**: Detects 3+ failed attempts to access admin resources
- **Suspicious IP Detection**: Detects when one IP is used by 3+ different users
- **PostgreSQL Storage**: Persistent database with indexed queries
- **REST API**: 7 endpoints for querying events and alerts
- **Docker Containerized**: One-command deployment with Docker Compose
- **Real-time Processing**: Concurrent event analysis using Go goroutines



**Prerequisites:** Docker Desktop installed and running

```bash
# 1. Clone the repository
git clone https://github.com/haladabbah/threat-detector.git
cd threat-detector

# 2. Start the system
docker-compose up --build

# 3. Test the API
curl http://localhost:8080/health
API Endpoints
bash# Health check
GET /health

# Get events (last day)
GET /api/events?timeframe=day

# Get events by type 
GET /api/events?type=LOGIN_ATTEMPT

# Get events by user
GET /api/events?user_id=user_3

# Get events by date range
GET /api/events?start_date=2025-10-10&end_date=2025-10-12

# Get all alerts
GET /api/alerts

# Get statistics
GET /api/stats

#Stop containers
docker-compose down

# Stop and remove all data
docker-compose down -v

```



# Project Structure
threat-detector/
├── api/                    # REST API handlers
│   ├── server.go          # HTTP server setup
│   ├── eventsHandler.go   # Event endpoints
│   ├── alertsHandler.go   # Alert endpoints
│   ├── health.go          # Health check
│   └── middleware.go      # CORS & utilities
├── database/
│   └── db_1.go            # PostgreSQL operations
├── detector/
│   └── analyzer.go        # Threat detection engine
├── alerter/
│   └── alerter.go         # Alert management
├── simulator/
│   └── generator.go       # Event simulation
├── models/
│   └── event.go           # Data structures
├── main.go                # Entry point
├── docker-compose.yml     # Container orchestration
└── Dockerfile             # Container definition



# tech stack
Language: Go 1.21+
Database: PostgreSQL 15
API: Native Go HTTP server
Containerization: Docker & Docker Compose
Architecture: Event-driven with concurrent processing

# Example Output
═══════════════════════════════════════════════════
 SECURITY ALERT DETECTED
═══════════════════════════════════════════════════
Rule: Brute Force Detection
Description: User user_3 had 6 failed login attempts in 2m0s from IP 192.168.111.91
Usage Examples
bash# Get failed login attempts
curl "http://localhost:8080/api/events?type=LOGIN_ATTEMPT" | jq '.events[] | select(.status == "FAILED")'

# Export all alerts
curl http://localhost:8080/api/alerts > alerts.json

# Check database directly
docker-compose exec postgres psql -U security_admin -d threat_detector


# What I Learned

Go concurrency with goroutines and channels
PostgreSQL integration and database design
RESTful API development
Docker containerization and orchestration
Real-time threat detection algorithms
Security monitoring concepts




