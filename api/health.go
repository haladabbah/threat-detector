package api

import (
	"net/http"
	"time"
)

// registerHealthRoutes registers health check endpoints
func (a *API) registerHealthRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/health", a.handleHealth)
}

// handleHealth checks if the API is running
func (a *API) handleHealth(w http.ResponseWriter, r *http.Request) {
	response := map[string]string{
		"status": "healthy",
		"time":   time.Now().Format(time.RFC3339),
	}
	writeJSON(w, http.StatusOK, response)
}
