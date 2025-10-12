package api

import (
	"log"
	"net/http"
	"time"
)

// registerEventRoutes registers all event-related endpoints
func (a *API) registerEventRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/events", a.handleGetEvents)
	mux.HandleFunc("/api/stats", a.handleGetStats)
}

// handleGetEvents handles event queries with multiple filter options
func (a *API) handleGetEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	query := r.URL.Query()

	// Route to appropriate handler based on query parameters
	if timeframe := query.Get("timeframe"); timeframe != "" {
		a.getEventsByTimeframe(w, timeframe)
	} else if eventType := query.Get("type"); eventType != "" {
		a.getEventsByType(w, eventType)
	} else if userID := query.Get("user_id"); userID != "" {
		a.getEventsByUser(w, userID)
	} else if startDate := query.Get("start_date"); startDate != "" {
		endDate := query.Get("end_date")
		a.getEventsByDateRange(w, startDate, endDate)
	} else {
		// Default: return last day
		a.getEventsByTimeframe(w, "day")
	}
}

// getEventsByTimeframe retrieves events within a timeframe
func (a *API) getEventsByTimeframe(w http.ResponseWriter, timeframe string) {
	events, err := a.db.GetEventsByTimeframe(timeframe)
	if err != nil {
		log.Printf("Error fetching events by timeframe: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to fetch events"})
		return
	}

	response := map[string]interface{}{
		"timeframe": timeframe,
		"count":     len(events),
		"events":    events,
	}
	writeJSON(w, http.StatusOK, response)
}

// getEventsByType retrieves events by type
func (a *API) getEventsByType(w http.ResponseWriter, eventType string) {
	events, err := a.db.GetEventsByType(eventType)
	if err != nil {
		log.Printf("Error fetching events by type: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to fetch events"})
		return
	}

	response := map[string]interface{}{
		"type":   eventType,
		"count":  len(events),
		"events": events,
	}
	writeJSON(w, http.StatusOK, response)
}

// getEventsByUser retrieves events for a specific user
func (a *API) getEventsByUser(w http.ResponseWriter, userID string) {
	events, err := a.db.GetEventsByUserID(userID)
	if err != nil {
		log.Printf("Error fetching events by user: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to fetch events"})
		return
	}

	response := map[string]interface{}{
		"user_id": userID,
		"count":   len(events),
		"events":  events,
	}
	writeJSON(w, http.StatusOK, response)
}

// getEventsByDateRange retrieves events within a date range
func (a *API) getEventsByDateRange(w http.ResponseWriter, startDateStr, endDateStr string) {
	startDate, err := time.Parse("2006-01-02", startDateStr)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid start_date format. Use YYYY-MM-DD"})
		return
	}

	var endDate time.Time
	if endDateStr != "" {
		endDate, err = time.Parse("2006-01-02", endDateStr)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid end_date format. Use YYYY-MM-DD"})
			return
		}
	} else {
		endDate = time.Now()
	}

	events, err := a.db.GetEventsByDateRange(startDate, endDate)
	if err != nil {
		log.Printf("Error fetching events by date range: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to fetch events"})
		return
	}

	response := map[string]interface{}{
		"start_date": startDate.Format("2006-01-02"),
		"end_date":   endDate.Format("2006-01-02"),
		"count":      len(events),
		"events":     events,
	}
	writeJSON(w, http.StatusOK, response)
}

// handleGetStats retrieves database statistics
func (a *API) handleGetStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	stats, err := a.db.GetStats()
	if err != nil {
		log.Printf("Error fetching stats: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to fetch statistics"})
		return
	}

	writeJSON(w, http.StatusOK, stats)
}
