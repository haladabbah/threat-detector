package alerter

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"threat-detector/database"
	"threat-detector/models"
)

// Alerter handles security alerts
type Alerter struct {
	alertChannel chan models.Alert
	alertList    []models.Alert
	mu           sync.Mutex
	logFile      *os.File
	db           *database.Database
}

// NewAlerter creates a new alert
func NewAlerter(alertChan chan models.Alert, db *database.Database) *Alerter {
	logFile, err := os.OpenFile("alerts.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		log.Printf("  Warning: Could not open log file: %v", err)
		logFile = nil
	}

	return &Alerter{
		alertChannel: alertChan,
		alertList:    []models.Alert{},
		logFile:      logFile,
		db:           db,
	}
}

// Start begins listening for alerts
func (a *Alerter) Start() {
	go func() {
		for alert := range a.alertChannel {
			a.handleAlert(alert)
		}
	}()
}

// handleAlert processes an incoming alert
func (a *Alerter) handleAlert(alert models.Alert) {
	a.mu.Lock()
	defer a.mu.Unlock()

	// Store in memory history
	a.alertList = append(a.alertList, alert)

	// Save to database
	if a.db != nil {
		if err := a.db.SaveAlert(alert); err != nil {
			log.Printf(" Error saving alert to database: %v", err)
		}
	}

	// Print to console with nice formatting
	a.printAlert(alert)

	// Write to log file
	if a.logFile != nil {
		a.logToFile(alert)
	}
}

// printAlert displays alert in console
func (a *Alerter) printAlert(alert models.Alert) {
	fmt.Println("\n" + strings.Repeat("-", 60))
	fmt.Println("SECURITY ALERT DETECTED")
	fmt.Println(strings.Repeat("-", 60))
	fmt.Printf("Alert ID: %s\n", alert.ID)
	fmt.Printf("Severity: %s\n", alert.Severity)
	fmt.Printf("Rule: %s\n", alert.RuleName)
	fmt.Printf("Description: %s\n", alert.Description)
	fmt.Printf("Detected At: %s\n", alert.DetectedAt.Format("2025-08-10 19:07:05"))
	fmt.Printf("Events Involved: %d\n", len(alert.Events))

	// Show first few events as evidence
	if len(alert.Events) > 0 {
		fmt.Println("\nRecent Events:")
		displayLimit := 3
		if len(alert.Events) < displayLimit {
			displayLimit = len(alert.Events)
		}

		for i := 0; i < displayLimit; i++ {
			e := alert.Events[i]
			fmt.Printf("  - %s | %s | %s | %s | %s\n",
				e.Timestamp.Format("19:07:05"),
				e.Type,
				e.Status,
				e.UserID,
				e.Resource)
		}

		if len(alert.Events) > displayLimit {
			fmt.Printf("  ... and %d more events\n", len(alert.Events)-displayLimit)
		}
	}

	fmt.Println(strings.Repeat("-", 60) + "\n")
}

// logToFile writes alert to JSON log file
func (a *Alerter) logToFile(alert models.Alert) {
	// Convert alert to JSON
	jsonData, e := json.MarshalIndent(alert, "", "  ")
	if e != nil {
		fmt.Printf("Error marshaling alert to JSON: %v\n", e)
		return
	}

	// Write to file
	_, e = a.logFile.WriteString(string(jsonData) + "\n")
	if e != nil {
		fmt.Printf("Error writing to log file: %v\n", e)
	}
}

// GetAlertStats returns statistics about detected alerts
func (a *Alerter) GetAlertStats() map[string]int {
	a.mu.Lock()
	defer a.mu.Unlock()

	stats := map[string]int{
		"total":    len(a.alertList),
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
	}

	for _, alert := range a.alertList {
		switch alert.Severity {
		case "CRITICAL":
			stats["critical"]++
		case "HIGH":
			stats["high"]++
		case "MEDIUM":
			stats["medium"]++
		case "LOW":
			stats["low"]++
		}
	}

	return stats
}

// PrintStats displays alert statistics
func (a *Alerter) PrintStats() {
	stats := a.GetAlertStats()

	fmt.Println(" Alert Statistics:")
	fmt.Printf("  Total Alerts: %d\n", stats["total"])
	fmt.Printf("  Critical: %d\n", stats["critical"])
	fmt.Printf("  High: %d\n", stats["high"])
	fmt.Printf("  Medium: %d\n", stats["medium"])
	fmt.Printf("  Low: %d\n", stats["low"])
}

// Close cleanup resources
func (a *Alerter) Close() {
	if a.logFile != nil {
		a.logFile.Close()
	}
}
