package bypass

// buckets reports how many time buckets a tenant's history holds.
func (m *Monitor) buckets(tenant string) int {
	h, ok := m.history.Get(tenant)
	if !ok {
		return 0
	}
	return len(h.minutes)
}
