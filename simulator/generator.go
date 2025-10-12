package simulator

import (
	"fmt"
	"math/rand"
	"threat-detector/models"
	"time"
)

// Generator simulates  creating security events channel with various patterns
type Generator struct {
	eventChannel chan models.Event // Channel to send events through
}

// NewGenerator creates a new event generator
func NewGenerator(eventChannel chan models.Event) *Generator {
	return &Generator{
		eventChannel: eventChannel,
	}
}

// Start begins generating events with different patterns
func (g *Generator) Start() {

	// Launch multiple goroutines to simulate different users/scenarios
	go g.simulateNormalUser("user_1")
	go g.simulateNormalUser("user_2")
	go g.simulateBruteForceAttack("user_3")
	go g.simulatePrivilegeEscalation("user_4")
	go g.simulateNormalUser("user_5")
}

// simulateNormalUser generates events for a regular user
func (g *Generator) simulateNormalUser(userID string) {
	ipAddress := g.randomIP()

	for {
		// Normal users login successfully
		g.sendEvent(models.Event{
			ID:        g.generateID(),
			Type:      models.LoginAttempt,
			Status:    models.Success,
			UserID:    userID,
			Resource:  "dashboard",
			IPAddress: ipAddress,
			Timestamp: time.Now(),
		})

		time.Sleep(time.Duration(rand.Intn(25)+10) * time.Second) // Random delay 10-35s

		// Normal users access files successfully
		g.sendEvent(models.Event{
			ID:        g.generateID(),
			Type:      models.FileAccess,
			Status:    models.Success,
			UserID:    userID,
			Resource:  g.randomFile(),
			IPAddress: ipAddress,
			Timestamp: time.Now(),
		})

		time.Sleep(time.Duration(rand.Intn(15)+5) * time.Second) // Random delay 5-20s
	}
}

// simulateBruteForceAttack simulates multiple failed login attempts

func (g *Generator) simulateBruteForceAttack(userID string) {
	ipAddress := g.randomIP()

	time.Sleep(3 * time.Second) // Wait a bit before attacking

	for {

		// Try to login 6 times rapidly with failures
		for i := 0; i < 6; i++ {
			g.sendEvent(models.Event{
				ID:        g.generateID(),
				Type:      models.LoginAttempt,
				Status:    models.Failed,
				UserID:    userID,
				Resource:  "login_page",
				IPAddress: ipAddress,
				Timestamp: time.Now(),
				Metadata: map[string]string{
					"attempt": fmt.Sprintf("%d", i+1),
				},
			})
			time.Sleep(2 * time.Second) // Quick succession
		}

		// Wait before next attack wave
		time.Sleep(time.Duration(rand.Intn(30)+20) * time.Second)
	}
}

// simulatePrivilegeEscalation simulates a user trying to access sensitive resources
func (g *Generator) simulatePrivilegeEscalation(userID string) {
	ipAddress := g.randomIP()

	time.Sleep(10 * time.Second) // Wait before starting

	for {
		// Try to access admin resources multiple times
		sensitive := []string{
			"/admin/users",
			"/admin/config",
			"/admin/secrets",
			"/root/passwords",
		}

		for _, resource := range sensitive {
			g.sendEvent(models.Event{
				ID:        g.generateID(),
				Type:      models.FileAccess,
				Status:    models.Failed, // Access denied but still suspicious
				UserID:    userID,
				Resource:  resource,
				IPAddress: ipAddress,
				Timestamp: time.Now(),
			})
			time.Sleep(3 * time.Second)
		}

		time.Sleep(time.Duration(rand.Intn(30)+20) * time.Second)
	}
}

// sendEvent sends an event through the channel
func (g *Generator) sendEvent(event models.Event) {
	g.eventChannel <- event
}

// Helper functions
func (g *Generator) generateID() string {
	return fmt.Sprintf("evt_%d", time.Now().UnixNano())
}

func (g *Generator) randomIP() string {
	return fmt.Sprintf("192.168.%d.%d", rand.Intn(255), rand.Intn(255))
}

func (g *Generator) randomFile() string {
	files := []string{"report.pdf", "data.csv", "config.json", "image.png", "document.docx"}
	return files[rand.Intn(len(files))]
}
