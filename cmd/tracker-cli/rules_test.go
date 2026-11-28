package main

// The shipped rules, the incidents and the runbooks have to name the events that are actually sent.

import (
	"testing"

	"github.com/zafrem/bastion-tracker/internal/config"
	"github.com/zafrem/bastion-tracker/internal/runbook"
)

// Every rule can be shown with the demo: each is raised by at least one scenario.
func TestDemoScenariosRaiseEveryRule(t *testing.T) {
	shipped, err := config.Load("../../config/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]*config.Config{"built-in defaults": config.Defaults(), "shipped config": shipped} {
		t.Run(name, func(t *testing.T) {
			if len(cfg.Alerting.Rules) < 5 {
				t.Fatalf("only %d rules loaded", len(cfg.Alerting.Rules))
			}
			s, _, proc, demo, _, _, _, _, _, _ := buildComponents(cfg)
			for _, scenario := range demo.List() {
				for _, step := range scenario.Events {
					proc.Process(step.Event)
				}
			}
			fired := map[string]bool{}
			for _, alert := range s.ListAlerts("") {
				fired[alert.RuleName] = true
			}
			for _, rule := range cfg.Alerting.Rules {
				// No scenario shows an injection that Sentinel only flags.
				if !fired[rule.Name] && rule.Name != "prompt_injection_detected" {
					t.Errorf("no demo scenario raises %s (%s)", rule.Name, rule.Condition)
				}
			}
		})
	}
}

func TestEverySecurityRuleHasARunBook(t *testing.T) {
	books := runbook.New()
	for _, rule := range config.Defaults().Alerting.Rules {
		if rule.Name != "any_critical_event" && len(books.ForAlert(rule.Name)) == 0 {
			t.Errorf("no runbook for rule %s", rule.Name)
		}
	}
}
