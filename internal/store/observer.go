package store

import (
	"slices"
	"time"
)

// Observer is told of every record the store takes in or changes, after it has, with a copy of the record:
//
//	"event"         models.BastionEvent
//	"alert"         models.Alert
//	"incident"      models.Incident
//	"login"         models.LoginAuditEvent
//	"token"         models.HoneyToken (added or triggered)
//	"token_deleted" the token ID, a string
//	"trigger"       models.HoneyTokenTrigger
//
// It is called on the writer's goroutine, so it must not block.
type Observer func(kind string, at time.Time, record any)

// AddObserver adds an observer. Observers cannot be removed.
func (s *Store) AddObserver(o Observer) {
	for {
		old := s.observers.Load()
		var next []Observer
		if old != nil {
			next = slices.Clone(*old)
		}
		next = append(next, o)
		if s.observers.CompareAndSwap(old, &next) {
			return
		}
	}
}

func (s *Store) observe(kind string, at time.Time, record any) {
	if list := s.observers.Load(); list != nil {
		for _, o := range *list {
			o(kind, at, record)
		}
	}
}
