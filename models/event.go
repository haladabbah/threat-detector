// Modified copy — cosmetic refactor by assistant
// Original file: threat detector/models/event.go
// Changes: renamed common short parameter names, adjusted formatting

package models

import "time"

// EventType represents different types of  events
type EventType string

const (
	LoginAttempt     EventType = "LOGIN_ATTEMPT"
	FileAccess       EventType = "FILE_ACCESS"
	APICall          EventType = "API_CALL"
	ResourceCreated  EventType = "RESOURCE_CREATED"
	PermissionChange EventType = "PERMISSION_CHANGE"
)

// EventStatus indicates whether the event succeeded or failed
type EventStatus string

const (
	Success EventStatus = "SUCCESS"
	Failed  EventStatus = "FAILED"
)

// Event represents a single  event
type Event struct {
	ID        string            `json:"id"`                 // Unique identifier for the event
	Type      EventType         `json:"type"`               // What kind of event (login, file access, etc.)
	Status    EventStatus       `json:"status"`             // Did it succeed or fail?
	UserID    string            `json:"user_id"`            // Who performed the action
	Resource  string            `json:"resource"`           // What was accessed
	IPAddress string            `json:"ip_address"`         // Where did it come from
	Timestamp time.Time         `json:"timestamp"`          // the  time it happened
	Metadata  map[string]string `json:"metadata,omitempty"` // Additional info
}

// Alert represents a security threat that was detected
type Alert struct {
	ID          string    `json:"id"`
	Severity    string    `json:"severity"`    // LOW, MEDIUM, HIGH, CRITICAL
	RuleName    string    `json:"rule_name"`   // Which detection rule triggered
	Description string    `json:"description"` // What happened
	Events      []Event   `json:"events"`      // The events that triggered this alert
	DetectedAt  time.Time `json:"detected_at"` // When we detected it
}
