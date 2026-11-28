package anomaly

// buckets reports how many time buckets a series holds.
func (bt *baselineTracker) buckets(module, eventType string) int {
	s, ok := bt.series.Get(baselineKey{module, eventType})
	if !ok {
		return 0
	}
	return len(s.minutes)
}
