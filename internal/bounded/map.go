// Package bounded provides a map with a fixed capacity, for state keyed by values that callers control.
package bounded

import "container/list"

// Map holds at most a fixed number of keys; when full, the least recently touched one is evicted.
// It is not safe for concurrent use.
type Map[K comparable, V any] struct {
	capacity int
	items    map[K]*list.Element
	order    *list.List // *entry, least recently touched first
	evicted  int
	// OnRemove, if set, is called for every entry that leaves the map.
	OnRemove func(K, *V)
}

type entry[K comparable, V any] struct {
	key   K
	value V
}

// New returns an empty Map holding at most capacity keys.
func New[K comparable, V any](capacity int) *Map[K, V] {
	return &Map[K, V]{capacity: max(capacity, 1), items: map[K]*list.Element{}, order: list.New()}
}

// Touch returns the value for key, adding a zero value if there is none, and marks the key as just used.
// The pointer stays valid until the entry is removed.
func (m *Map[K, V]) Touch(key K) *V {
	if el, ok := m.items[key]; ok {
		m.order.MoveToBack(el)
		return &el.Value.(*entry[K, V]).value
	}
	for len(m.items) >= m.capacity {
		m.Evict()
	}
	e := &entry[K, V]{key: key}
	m.items[key] = m.order.PushBack(e)
	return &e.value
}

// Get returns the value for key without marking it as used.
func (m *Map[K, V]) Get(key K) (*V, bool) {
	if el, ok := m.items[key]; ok {
		return &el.Value.(*entry[K, V]).value, true
	}
	return nil, false
}

// Evict removes the least recently touched entry to make room, and counts it.
func (m *Map[K, V]) Evict() {
	if m.removeOldest() {
		m.evicted++
	}
}

// Expire removes entries, least recently touched first, for as long as stale reports true. These are not counted
// as evictions: nothing of use was lost.
func (m *Map[K, V]) Expire(stale func(*V) bool) {
	for el := m.order.Front(); el != nil && stale(&el.Value.(*entry[K, V]).value); el = m.order.Front() {
		m.removeOldest()
	}
}

func (m *Map[K, V]) removeOldest() bool {
	el := m.order.Front()
	if el == nil {
		return false
	}
	e := m.order.Remove(el).(*entry[K, V])
	delete(m.items, e.key)
	if m.OnRemove != nil {
		m.OnRemove(e.key, &e.value)
	}
	return true
}

// Each calls f for every value.
func (m *Map[K, V]) Each(f func(*V)) {
	for el := m.order.Front(); el != nil; el = el.Next() {
		f(&el.Value.(*entry[K, V]).value)
	}
}

// Len is the number of keys held.
func (m *Map[K, V]) Len() int { return len(m.items) }

// Capacity is the most keys the map holds.
func (m *Map[K, V]) Capacity() int { return m.capacity }

// Evicted counts the entries removed to make room.
func (m *Map[K, V]) Evicted() int { return m.evicted }
