package detector

import (
	"fmt"
	"log"
	"sync"
	"threat-detector/database"
	"threat-detector/models"
	"time"
)

// Analyzer monitors events and detects threats
type Analyzer struct {
	eventChannel chan models.Event
	alertChannel chan models.Alert
	eventsMap    map[string][]models.Event
	mu           sync.Mutex
	windowSize   time.Duration
	db           *database.Database
}

// NewAnalyzer creates a threat detection analyzer
func NewAnalyzer(eventChannel chan models.Event, alertChannel chan models.Alert, db *database.Database) *Analyzer {
	return &Analyzer{
		eventChannel: eventChannel,
		alertChannel: alertChannel,
		eventsMap:    make(map[string][]models.Event),
		windowSize:   2 * time.Minute,
		db:           db,
	}
}

// Start begins analyzing events for threats
func (a *Analyzer) Start() {
	go func() {
		for event := range a.eventChannel {
			// Save event to database
			if a.db != nil {
				if err := a.db.SaveEvent(event); err != nil {
					log.Printf("Error saving event to database: %v", err)
				}
			}

			// Store in memory for real-time analysis
			a.storeEvent(event)

			// Run detection rules
			a.detectBruteForce(event)
			a.detectPrivilegeEscalation(event)
			a.detectSuspiciousIPActivity(event)

			// Clean up old events to save memory
			a.cleanOldEvents()
		}
	}()
}

// storeEvent adds an event to our in-memory store
func (a *Analyzer) storeEvent(event models.Event) {
	a.mu.Lock()         // Lock before modifying shared data
	defer a.mu.Unlock() // Unlock when function exits

	// Create a list for this user if it doesn't exist
	if _, exists := a.eventsMap[event.UserID]; !exists {
		a.eventsMap[event.UserID] = []models.Event{}
	}

	// Add the event to the user's event history
	a.eventsMap[event.UserID] = append(a.eventsMap[event.UserID], event)
}

// Rule: 5+ failed logins within 2 minutes = ALERT!
func (a *Analyzer) detectBruteForce(event models.Event) {
	// Only check when we see a failed login
	if event.Type != models.LoginAttempt || event.Status != models.Failed {
		return
	}

	a.mu.Lock()
	userEvents := a.eventsMap[event.UserID]
	a.mu.Unlock()

	// Count failed logins in the time window
	failedLogins := []models.Event{}
	cutoffTime := time.Now().Add(-a.windowSize)

	for _, e := range userEvents {
		if e.Type == models.LoginAttempt &&
			e.Status == models.Failed &&
			e.Timestamp.After(cutoffTime) {
			failedLogins = append(failedLogins, e)
		}
	}

	// If we found 5 or more failed logins, trigger an alert!
	if len(failedLogins) >= 5 {
		alert := models.Alert{
			ID:       fmt.Sprintf("alert_%d", time.Now().UnixNano()),
			Severity: "HIGH",
			RuleName: "Brute Force Detection",
			Description: fmt.Sprintf("User %s had %d failed login attempts in %v from IP %s",
				event.UserID, len(failedLogins), a.windowSize, event.IPAddress),
			Events:     failedLogins,
			DetectedAt: time.Now(),
		}

		a.alertChannel <- alert // Send alert through channel
	}
}

// Rule: 3+ failed access attempts to sensitive resources within 2 minutes = ALERT!
func (a *Analyzer) detectPrivilegeEscalation(event models.Event) {
	// Only check file access events
	if event.Type != models.FileAccess {
		return
	}

	// Check if trying to access sensitive resources
	sensitiveKeywords := []string{"admin", "root", "secret", "password", "config"}
	isSensitive := false
	for _, keyword := range sensitiveKeywords {
		if contains(event.Resource, keyword) {
			isSensitive = true
			break
		}
	}

	if !isSensitive {
		return
	}

	a.mu.Lock()
	userEvents := a.eventsMap[event.UserID]
	a.mu.Unlock()

	// Count failed sensitive access attempts
	suspiciousAttempts := []models.Event{}
	cutoffTime := time.Now().Add(-a.windowSize)

	for _, e := range userEvents {
		if e.Type == models.FileAccess &&
			e.Status == models.Failed &&
			e.Timestamp.After(cutoffTime) {
			// Check if this event is also sensitive
			for _, keyword := range sensitiveKeywords {
				if contains(e.Resource, keyword) {
					suspiciousAttempts = append(suspiciousAttempts, e)
					break
				}
			}
		}
	}

	// If 3+ attempts to access sensitive resources, alert!
	if len(suspiciousAttempts) >= 3 {
		alert := models.Alert{
			ID:       fmt.Sprintf("alert_%d", time.Now().UnixNano()),
			Severity: "CRITICAL",
			RuleName: "Privilege Escalation Attempt",
			Description: fmt.Sprintf("User %s attempted to access %d sensitive resources from IP %s",
				event.UserID, len(suspiciousAttempts), event.IPAddress),
			Events:     suspiciousAttempts,
			DetectedAt: time.Now(),
		}

		a.alertChannel <- alert
	}
}

// Rule: Same IP used by 3+ different users = ALERT!
func (a *Analyzer) detectSuspiciousIPActivity(event models.Event) {
	a.mu.Lock()
	defer a.mu.Unlock()

	// Group events by IP address
	ipUsers := make(map[string]map[string]bool) // IP -> set of users
	time_window := time.Now().Add(-a.windowSize)

	// Check all recent events
	for _, events := range a.eventsMap {
		for _, e := range events {
			if e.Timestamp.After(time_window) {
				if _, exists := ipUsers[e.IPAddress]; !exists {
					ipUsers[e.IPAddress] = make(map[string]bool)
				}
				ipUsers[e.IPAddress][e.UserID] = true
			}
		}
	}

	// Check if any IP has multiple users
	for ip, users := range ipUsers {
		if len(users) >= 3 {
			// Collect evidence events
			evidenceEvents := []models.Event{}
			for _, events := range a.eventsMap {
				for _, e := range events {
					if e.IPAddress == ip && e.Timestamp.After(time_window) {
						evidenceEvents = append(evidenceEvents, e)
						if len(evidenceEvents) >= 10 { // Limit evidence size
							break
						}
					}
				}
			}

			userList := ""
			for user := range users {
				userList += user + ", "
			}

			alert := models.Alert{
				ID:       fmt.Sprintf("alert_%d", time.Now().UnixNano()),
				Severity: "MEDIUM",
				RuleName: "Suspicious IP Activity",
				Description: fmt.Sprintf("IP %s used by %d different users: %s",
					ip, len(users), userList),
				Events:     evidenceEvents,
				DetectedAt: time.Now(),
			}

			a.alertChannel <- alert
			break // Only alert once per cycle
		}
	}
}

// cleanOldEvents removes events older than our window to save memory
func (a *Analyzer) cleanOldEvents() {
	a.mu.Lock()
	defer a.mu.Unlock()

	cutoffTime := time.Now().Add(-a.windowSize)

	for userID, events := range a.eventsMap {
		// Filter out old events
		recentEvents := []models.Event{}
		for _, e := range events {
			if e.Timestamp.After(cutoffTime) {
				recentEvents = append(recentEvents, e)
			}
		}
		a.eventsMap[userID] = recentEvents
	}
}

// Helper function to check if a string contains a substring
func contains(str, substr string) bool {
	return len(str) >= len(substr) &&
		(str == substr ||
			len(str) > len(substr) &&
				(hasSubstring(str, substr)))
}

func hasSubstring(str, substr string) bool {
	for i := 0; i <= len(str)-len(substr); i++ {
		if str[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
