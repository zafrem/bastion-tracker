package alerts

import (
	"testing"

	"github.com/zafrem/bastion-tracker/internal/models"
)

func TestHoneyTokenDetectionCondition(t *testing.T) {
	for eventType, want := range map[string]bool{
		"honey_token_accessed": true, "honey_token_retrieved": true, "honey_token_referenced": true,
		"honey_token_leaked": true, "honey_token_triggered": true,
		"honey_token_created": false, "honey_token_injected": false, "honey_token_alert": false, "anonymized": false,
	} {
		if got := matches("detection:honey_token", models.BastionEvent{Module: "vault", EventType: eventType}); got != want {
			t.Errorf("%s: matches = %v, want %v", eventType, got, want)
		}
	}
}
