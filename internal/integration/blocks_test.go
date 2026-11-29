package integration_test

// Sentinel records a blocked input twice: input_validated says how the check ended, and a second event says why it
// was blocked. It is one block.

import (
	"testing"

	"github.com/zafrem/bastion-tracker/internal/models"
)

func TestOneBlockedRequestCountsOnce(t *testing.T) {
	for _, why := range []string{"injection_blocked", "request_blocked"} {
		t.Run(why, func(t *testing.T) {
			r := newRig(t)
			request := func(user string) {
				r.proc.Process(evt("sentinel", why, "blocked", "", "acme", user))
				r.proc.Process(evt("sentinel", "input_validated", "blocked", "", "acme", user))
			}
			repeated := func() (n int) {
				for _, a := range r.anomalies {
					if a.Pattern == "repeated_block" {
						n++
					}
				}
				return n
			}
			request("bob")
			request("bob")
			if repeated() != 0 {
				t.Errorf("two blocked requests count as the three it takes: %d", repeated())
			}
			if got := r.store.DashboardSummary().BlockedRequests1h; got != 2 {
				t.Errorf("dashboard: %d blocked requests, want 2", got)
			}
			if got := r.store.TenantActivity("acme").BlockedCount1h; got != 2 {
				t.Errorf("tenant: %d blocked requests, want 2", got)
			}
			request("bob")
			if repeated() != 1 {
				t.Errorf("repeated_block after three blocked requests: %d", repeated())
			}
		})
	}
}

// output_validated is the only record of a blocked response, and input_validated from another module stands alone.
func TestOtherBlocksStillCount(t *testing.T) {
	r := newRig(t)
	for _, ev := range []models.BastionEvent{
		evt("sentinel", "output_validated", "BLOCKED", "", "acme", "bob"),
		evt("navigator", "input_validated", "blocked", "", "acme", "bob"),
		evt("sentinel", "industry_filter_blocked", "blocked", "", "acme", "bob"),
	} {
		r.proc.Process(ev)
	}
	if got := r.store.DashboardSummary().BlockedRequests1h; got != 3 {
		t.Errorf("%d blocked requests, want 3", got)
	}
}
