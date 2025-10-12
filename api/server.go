package api

import (
	"log"
	"net/http"
	"threat-detector/database"
)

type API struct {
	db *database.Database
}

func NewAPI(db *database.Database) *API {
	return &API{db: db}
}

// Start starts the HTTP server with all routes
func (a *API) Start(port string) error {
	mux := http.NewServeMux()

	// Register all routes
	a.registerHealthRoutes(mux)
	a.registerEventRoutes(mux)
	a.registerAlertRoutes(mux)

	// Apply middleware
	handler := corsMiddleware(mux)

	log.Printf(" API server starting on port %s", port)
	log.Println(" Available endpoints:")
	log.Println("  GET /health - Health check")
	log.Println("  GET /api/events?timeframe=day|week|month - Get events by timeframe")
	log.Println("  GET /api/events?type=LOGIN_ATTEMPT - Get events by type")
	log.Println("  GET /api/events?user_id=user_1 - Get events by user")
	log.Println("  GET /api/events?start_date=YYYY-MM-DD&end_date=YYYY-MM-DD - Get events by date range")
	log.Println("  GET /api/alerts - Get all alerts")
	log.Println("  GET /api/stats - Get database statistics")

	return http.ListenAndServe(":"+port, handler)
}
