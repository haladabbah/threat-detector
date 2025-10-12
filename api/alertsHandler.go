package api

import (
	"log"
	"net/http"
)

// registerAlertRoutes registers all alert-related endpoints
func (a *API) registerAlertRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/alerts", a.handleGetAlerts)
}

// handleGetAlerts retrieves all alerts
func (a *API) handleGetAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	alerts, err := a.db.GetAllAlerts()
	if err != nil {
		log.Printf("Error fetching alerts: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to fetch alerts"})
		return
	}

	response := map[string]interface{}{
		"count":  len(alerts),
		"alerts": alerts,
	}
	writeJSON(w, http.StatusOK, response)
}
