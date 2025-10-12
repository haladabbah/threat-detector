package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"threat-detector/alerter"
	"threat-detector/api"
	"threat-detector/database"
	"threat-detector/detector"
	"threat-detector/models"
	"threat-detector/simulator"
	"time"
)

func main() {
	fmt.Println("THREAT DETECTION SIMULATOR ")

	// Get database configuration from environment
	dbConfig := getDatabaseConfig()

	// Connect to database with retry
	db, err := database.NewDatabase(
		dbConfig["host"],
		dbConfig["port"],
		dbConfig["user"],
		dbConfig["password"],
		dbConfig["dbname"],
	)
	if err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}
	defer db.Close()

	// Create channels with buffers
	eventChan := make(chan models.Event, 100)
	alertChan := make(chan models.Alert, 50)

	// Initialize all components
	eventGenerator := simulator.NewGenerator(eventChan)
	threatAnalyzer := detector.NewAnalyzer(eventChan, alertChan, db)
	alertHandler := alerter.NewAlerter(alertChan, db)

	// Start API server in a goroutine
	apiServer := api.NewAPI(db)
	apiPort := getEnv("API_PORT", "8080")
	go func() {
		if err := apiServer.Start(apiPort); err != nil {
			log.Fatalf("API server failed: %v", err)
		}
	}()

	// Give API server time to start
	time.Sleep(2 * time.Second)

	// Start all detection components
	eventGenerator.Start()
	threatAnalyzer.Start()
	alertHandler.Start()

	log.Println("System is running!")
	log.Println(" Press Ctrl+C to stop...")

	// Setup graceful shutdown
	signalChan := make(chan os.Signal, 1)
	signal.Notify(signalChan, os.Interrupt, syscall.SIGTERM)

	// Status updates ticker
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	// Main loop
	for {
		select {
		case <-signalChan:

			// Get final statistics
			alertHandler.PrintStats()

			stats, err := db.GetStats()
			if err == nil {
				log.Println(" Final Database Statistics:")
				for key, value := range stats {
					log.Printf("   %s: %v", key, value)
				}
			}

			alertHandler.Close()
			log.Println(" Shutdown complete")
			return

		case <-ticker.C:
			// Print periodic status
			stats, err := db.GetStats()
			if err == nil {
				if totalEvents, ok := stats["total_events"].(int); ok {
					if totalAlerts, ok := stats["total_alerts"].(int); ok {
						log.Printf(" Status: %d events | %d alerts detected | System running...",
							totalEvents, totalAlerts)
					}
				}
			}
		}
	}
}

// getDatabaseConfig retrieves database configuration from environment
func getDatabaseConfig() map[string]string {
	return map[string]string{
		"host":     getEnv("DB_HOST", "localhost"),
		"port":     getEnv("DB_PORT", "5432"),
		"user":     getEnv("DB_USER", "security_admin"),
		"password": getEnv("DB_PASSWORD", "secure_password_123"),
		"dbname":   getEnv("DB_NAME", "threat_detector"),
	}
}

// getEnv retrieves an environment variable or returns a default value
func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}
