package models

import "strings"

// honeyTokenLifecycle are honey-token event types that report housekeeping rather than someone touching one.
var honeyTokenLifecycle = map[string]bool{
	"honey_token_created":  true, // Vault generated a token
	"honey_token_injected": true, // Vault planted it in a dataset
	"honey_token_alert":    true, // Tracker's own report of a detection
}

// IsHoneyTokenDetection reports whether an event type says that a honey-token was touched. A honey-token event
// type that is not known to be housekeeping counts, so that a new kind of detection is not missed.
func IsHoneyTokenDetection(eventType string) bool {
	return strings.HasPrefix(eventType, "honey_token_") && !honeyTokenLifecycle[eventType]
}
