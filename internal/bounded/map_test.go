package bounded

import (
	"slices"
	"testing"
)

func TestMap_EvictsTheLeastRecentlyTouched(t *testing.T) {
	m := New[string, int](2)
	var removed []string
	m.OnRemove = func(k string, _ *int) { removed = append(removed, k) }
	*m.Touch("a") = 1
	*m.Touch("b") = 2
	m.Touch("a")
	m.Touch("c") // b is the least recently touched

	if _, ok := m.Get("b"); ok || !slices.Equal(removed, []string{"b"}) {
		t.Errorf("removed %v, want only b", removed)
	}
	if v, ok := m.Get("a"); !ok || *v != 1 {
		t.Error("a lost its value")
	}
	if m.Len() != 2 || m.Evicted() != 1 {
		t.Errorf("len %d, evicted %d", m.Len(), m.Evicted())
	}
	m.Expire(func(v *int) bool { return *v == 1 })
	if m.Len() != 1 || m.Evicted() != 1 || len(removed) != 2 {
		t.Errorf("after expiry: len %d, evicted %d, removed %v", m.Len(), m.Evicted(), removed)
	}
}
