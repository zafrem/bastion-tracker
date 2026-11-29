package store

import "time"

// Observer is told of every record the store takes in or changes, after it has: kind is "event", "alert",
// "incident" or "login", and record is a copy of it. It is called on the writer's goroutine, so it must not block.
type Observer func(kind string, at time.Time, record any)

// SetObserver sets the observer (nil removes it).
func (s *Store) SetObserver(o Observer) {
	if o == nil {
		s.observer.Store(nil)
		return
	}
	s.observer.Store(&o)
}

func (s *Store) observe(kind string, at time.Time, record any) {
	if o := s.observer.Load(); o != nil {
		(*o)(kind, at, record)
	}
}
