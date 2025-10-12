package database

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"threat-detector/models"

	_ "github.com/lib/pq"
)

type Database struct {
	conn *sql.DB
}

// NewDatabase creates a new database connection
func NewDatabase(host, port, user, password, dbname string) (*Database, error) {
	connStr := fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable",
		host, port, user, password, dbname)

	// Retry connection with exponential backoff
	var db *sql.DB
	var err error
	maxRetries := 10

	for i := 0; i < maxRetries; i++ {
		db, err = sql.Open("postgres", connStr)
		if err == nil {
			err = db.Ping()
			if err == nil {
				break
			}
		}

		waitTime := time.Duration(i+1) * time.Second
		log.Printf("Failed to connect to database (attempt %d/%d), retrying in %v: %v",
			i+1, maxRetries, waitTime, err)
		time.Sleep(waitTime)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to connect to database after %d attempts: %v", maxRetries, err)
	}

	log.Println("Successfully connected to database")

	database := &Database{conn: db}

	// Initialize schema
	if err := database.InitSchema(); err != nil {
		return nil, fmt.Errorf("failed to initialize schema: %v", err)
	}

	return database, nil
}

// InitSchema creates the necessary tables
func (d *Database) InitSchema() error {
	schema := `
	CREATE TABLE IF NOT EXISTS events (
		id VARCHAR(255) PRIMARY KEY,
		type VARCHAR(50) NOT NULL,
		status VARCHAR(20) NOT NULL,
		user_id VARCHAR(255) NOT NULL,
		resource VARCHAR(500),
		ip_address VARCHAR(45) NOT NULL,
		timestamp TIMESTAMP NOT NULL,
		metadata JSONB,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
	);

	CREATE INDEX IF NOT EXISTS idx_events_user_id ON events(user_id);
	CREATE INDEX IF NOT EXISTS idx_events_type ON events(type);
	CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
	CREATE INDEX IF NOT EXISTS idx_events_ip_address ON events(ip_address);
	CREATE INDEX IF NOT EXISTS idx_events_status ON events(status);

	CREATE TABLE IF NOT EXISTS alerts (
		id VARCHAR(255) PRIMARY KEY,
		severity VARCHAR(20) NOT NULL,
		rule_name VARCHAR(255) NOT NULL,
		description TEXT,
		detected_at TIMESTAMP NOT NULL,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
	);

	CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
	CREATE INDEX IF NOT EXISTS idx_alerts_detected_at ON alerts(detected_at);

	CREATE TABLE IF NOT EXISTS alert_events (
		alert_id VARCHAR(255) REFERENCES alerts(id) ON DELETE CASCADE,
		event_id VARCHAR(255) REFERENCES events(id) ON DELETE CASCADE,
		PRIMARY KEY (alert_id, event_id)
	);
	`

	_, err := d.conn.Exec(schema)
	if err != nil {
		return fmt.Errorf("error creating schema: %v", err)
	}

	log.Println("Database schema initialized successfully")
	return nil
}

// SaveEvent stores an event in the database
func (d *Database) SaveEvent(event models.Event) error {
	metadata, err := json.Marshal(event.Metadata)
	if err != nil {
		metadata = []byte("{}")
	}

	query := `
		INSERT INTO events (id, type, status, user_id, resource, ip_address, timestamp, metadata)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (id) DO NOTHING
	`

	_, err = d.conn.Exec(query,
		event.ID,
		event.Type,
		event.Status,
		event.UserID,
		event.Resource,
		event.IPAddress,
		event.Timestamp,
		metadata,
	)

	return err
}

// SaveAlert stores an alert and its associated events
func (d *Database) SaveAlert(alert models.Alert) error {
	tx, err := d.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Insert alert
	alertQuery := `
		INSERT INTO alerts (id, severity, rule_name, description, detected_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (id) DO NOTHING
	`
	_, err = tx.Exec(alertQuery,
		alert.ID,
		alert.Severity,
		alert.RuleName,
		alert.Description,
		alert.DetectedAt,
	)
	if err != nil {
		return err
	}

	// Link alert to events
	eventQuery := `
		INSERT INTO alert_events (alert_id, event_id)
		VALUES ($1, $2)
		ON CONFLICT DO NOTHING
	`
	for _, event := range alert.Events {
		_, err = tx.Exec(eventQuery, alert.ID, event.ID)
		if err != nil {
			return err
		}
	}

	return tx.Commit()
}

// GetEventsByTimeframe retrieves events within a specific timeframe
func (d *Database) GetEventsByTimeframe(timeframe string) ([]models.Event, error) {
	var duration time.Duration

	switch timeframe {
	case "hour":
		duration = time.Hour
	case "day":
		duration = 24 * time.Hour
	case "week":
		duration = 7 * 24 * time.Hour
	case "month":
		duration = 30 * 24 * time.Hour
	default:
		duration = 24 * time.Hour
	}

	startTime := time.Now().Add(-duration)

	query := `
		SELECT id, type, status, user_id, resource, ip_address, timestamp, metadata
		FROM events
		WHERE timestamp >= $1
		ORDER BY timestamp DESC
		LIMIT 1000
	`

	return d.queryEvents(query, startTime)
}

// GetEventsByType retrieves events by type
func (d *Database) GetEventsByType(eventType string) ([]models.Event, error) {
	query := `
		SELECT id, type, status, user_id, resource, ip_address, timestamp, metadata
		FROM events
		WHERE type = $1
		ORDER BY timestamp DESC
		LIMIT 1000
	`

	return d.queryEvents(query, eventType)
}

// GetEventsByUserID retrieves events for a specific user
func (d *Database) GetEventsByUserID(userID string) ([]models.Event, error) {
	query := `
		SELECT id, type, status, user_id, resource, ip_address, timestamp, metadata
		FROM events
		WHERE user_id = $1
		ORDER BY timestamp DESC
		LIMIT 1000
	`

	return d.queryEvents(query, userID)
}

// GetEventsByDateRange retrieves events within a date range
func (d *Database) GetEventsByDateRange(startDate, endDate time.Time) ([]models.Event, error) {
	query := `
		SELECT id, type, status, user_id, resource, ip_address, timestamp, metadata
		FROM events
		WHERE timestamp >= $1 AND timestamp <= $2
		ORDER BY timestamp DESC
		LIMIT 1000
	`

	return d.queryEvents(query, startDate, endDate)
}

// GetAllAlerts retrieves all alerts
func (d *Database) GetAllAlerts() ([]models.Alert, error) {
	query := `
		SELECT id, severity, rule_name, description, detected_at
		FROM alerts
		ORDER BY detected_at DESC
		LIMIT 500
	`

	rows, err := d.conn.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var alerts []models.Alert
	for rows.Next() {
		var alert models.Alert
		err := rows.Scan(
			&alert.ID,
			&alert.Severity,
			&alert.RuleName,
			&alert.Description,
			&alert.DetectedAt,
		)
		if err != nil {
			return nil, err
		}

		// Load associated events
		events, err := d.getAlertEvents(alert.ID)
		if err == nil {
			alert.Events = events
		}

		alerts = append(alerts, alert)
	}

	return alerts, rows.Err()
}

// Helper function to query events
func (d *Database) queryEvents(query string, args ...interface{}) ([]models.Event, error) {
	rows, err := d.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var events []models.Event
	for rows.Next() {
		var event models.Event
		var metadataJSON []byte

		err := rows.Scan(
			&event.ID,
			&event.Type,
			&event.Status,
			&event.UserID,
			&event.Resource,
			&event.IPAddress,
			&event.Timestamp,
			&metadataJSON,
		)
		if err != nil {
			return nil, err
		}

		// Parse metadata
		if len(metadataJSON) > 0 {
			json.Unmarshal(metadataJSON, &event.Metadata)
		}

		events = append(events, event)
	}

	return events, rows.Err()
}

// Helper function to get events associated with an alert
func (d *Database) getAlertEvents(alertID string) ([]models.Event, error) {
	query := `
		SELECT e.id, e.type, e.status, e.user_id, e.resource, e.ip_address, e.timestamp, e.metadata
		FROM events e
		JOIN alert_events ae ON e.id = ae.event_id
		WHERE ae.alert_id = $1
		ORDER BY e.timestamp DESC
	`

	return d.queryEvents(query, alertID)
}

// GetStats returns database statistics
func (d *Database) GetStats() (map[string]interface{}, error) {
	stats := make(map[string]interface{})

	// Total events
	var totalEvents int
	err := d.conn.QueryRow("SELECT COUNT(*) FROM events").Scan(&totalEvents)
	if err != nil {
		return nil, err
	}
	stats["total_events"] = totalEvents

	// Total alerts
	var totalAlerts int
	err = d.conn.QueryRow("SELECT COUNT(*) FROM alerts").Scan(&totalAlerts)
	if err != nil {
		return nil, err
	}
	stats["total_alerts"] = totalAlerts

	// Events by type
	typeQuery := `
		SELECT type, COUNT(*) as count
		FROM events
		GROUP BY type
	`
	rows, err := d.conn.Query(typeQuery)
	if err == nil {
		defer rows.Close()
		eventTypes := make(map[string]int)
		for rows.Next() {
			var eventType string
			var count int
			if err := rows.Scan(&eventType, &count); err == nil {
				eventTypes[eventType] = count
			}
		}
		stats["events_by_type"] = eventTypes
	}

	return stats, nil
}

// Close closes the database connection
func (d *Database) Close() error {
	return d.conn.Close()
}
