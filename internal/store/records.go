package store

// Alerts, incidents and honey-token triggers are kept in memory under fixed limits.

import (
	"cmp"
	"container/list"
	"slices"
	"strings"
	"time"

	"github.com/zafrem/bastion-tracker/internal/models"
)

const (
	// DefaultMaxAlerts and DefaultMaxIncidents are how many are held unless WithRecordLimits says otherwise.
	DefaultMaxAlerts    = 10_000
	DefaultMaxIncidents = 10_000

	// For each honey-token the first triggers, which show how an intrusion began, and the latest are kept.
	FirstTriggersKept  = 100
	LatestTriggersKept = 900

	// The most bytes kept of text taken from events and requests.
	MaxIdentifier = 256
	MaxText       = 1024
	MaxNotes      = 8192
)

// WithRecordLimits sets the most alerts and incidents held (0 or less = the default).
func WithRecordLimits(maxAlerts, maxIncidents int) Option {
	return func(s *Store) {
		if maxAlerts > 0 {
			s.alerts.capacity = maxAlerts
		}
		if maxIncidents > 0 {
			s.incidents.capacity = maxIncidents
		}
	}
}

// ─── Ledger ───────────────────────────────────────────────────────────────────

// Ranks order records by how much it matters to keep them: resolved ones go first, then the least severe.
const (
	rankResolved = iota
	rankInfo
	rankWarning
	rankError
	rankCritical
	ranks
)

func rankOf(resolved bool, severity string) int {
	switch {
	case resolved:
		return rankResolved
	case severity == "critical":
		return rankCritical
	case severity == "error":
		return rankError
	case severity == "warning":
		return rankWarning
	}
	return rankInfo
}

// ledger holds a limited number of records by ID. When it is full, the record of the lowest rank that entered
// that rank longest ago makes room; a new record that ranks below everything held is itself not kept.
type ledger[T any] struct {
	capacity int
	items    map[string]*list.Element
	byRank   [ranks]list.List // of *ledgerItem[T]
	// Since start:
	evictedResolved, evictedUnresolved int
}

type ledgerItem[T any] struct {
	id    string
	rank  int
	value *T
}

func newLedger[T any](capacity int) *ledger[T] {
	return &ledger[T]{capacity: capacity, items: map[string]*list.Element{}}
}

func (l *ledger[T]) get(id string) (*T, bool) {
	if el, ok := l.items[id]; ok {
		return el.Value.(*ledgerItem[T]).value, true
	}
	return nil, false
}

// put adds a record, or replaces the one with the same ID.
func (l *ledger[T]) put(id string, rank int, value *T) {
	if el, ok := l.items[id]; ok {
		el.Value.(*ledgerItem[T]).value = value
		l.rerank(id, rank)
		return
	}
	if len(l.items) >= l.capacity {
		lowest := 0
		for l.byRank[lowest].Len() == 0 {
			lowest++
		}
		if rank < lowest {
			l.count(rank)
			return
		}
		old := l.byRank[lowest].Remove(l.byRank[lowest].Front()).(*ledgerItem[T])
		delete(l.items, old.id)
		l.count(lowest)
	}
	l.items[id] = l.byRank[rank].PushBack(&ledgerItem[T]{id: id, rank: rank, value: value})
}

// rerank must be called after a change to a record that may alter its rank.
func (l *ledger[T]) rerank(id string, rank int) {
	el, ok := l.items[id]
	if !ok {
		return
	}
	item := el.Value.(*ledgerItem[T])
	if item.rank == rank {
		return
	}
	l.byRank[item.rank].Remove(el)
	item.rank = rank
	l.items[id] = l.byRank[rank].PushBack(item)
}

func (l *ledger[T]) count(rank int) {
	if rank == rankResolved {
		l.evictedResolved++
	} else {
		l.evictedUnresolved++
	}
}

func (l *ledger[T]) each(f func(*T)) {
	for i := range l.byRank {
		for el := l.byRank[i].Front(); el != nil; el = el.Next() {
			f(el.Value.(*ledgerItem[T]).value)
		}
	}
}

// newestFirst copies the records keep accepts, ordered by creation time and then ID.
func newestFirst[T any](l *ledger[T], keep func(*T) bool, key func(*T) (time.Time, string)) []T {
	matches := make([]*T, 0, len(l.items))
	l.each(func(v *T) {
		if keep(v) {
			matches = append(matches, v)
		}
	})
	slices.SortFunc(matches, func(a, b *T) int {
		at, aid := key(a)
		bt, bid := key(b)
		// IDs are numbered: a longer one is later.
		return cmp.Or(bt.Compare(at), cmp.Compare(len(bid), len(aid)), strings.Compare(bid, aid))
	})
	out := make([]T, len(matches))
	for i, v := range matches {
		out[i] = *v
	}
	return out
}

// ─── What is kept of a record ─────────────────────────────────────────────────

// cut shortens s to at most n bytes without splitting a character. The result does not share memory with a
// longer original.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.Clone(strings.ToValidUTF8(s[:n], ""))
}

func keptAlert(al models.Alert) *models.Alert {
	al.Module = cut(al.Module, MaxIdentifier)
	al.TenantID = cut(al.TenantID, MaxIdentifier)
	al.Message = cut(al.Message, MaxText)
	return &al
}

func keptIncident(inc models.Incident) *models.Incident {
	inc.TenantID = cut(inc.TenantID, MaxIdentifier)
	inc.Title = cut(inc.Title, MaxText)
	inc.Description = cut(inc.Description, MaxText)
	inc.Notes = cut(inc.Notes, MaxNotes)
	if inc.EventIDs != nil {
		ids := make([]string, len(inc.EventIDs))
		for i, id := range inc.EventIDs {
			ids[i] = cut(id, MaxIdentifier)
		}
		inc.EventIDs = ids
	}
	return &inc
}

// ─── Honey-token triggers ─────────────────────────────────────────────────────

// triggerLog keeps the first and the latest triggers of one token.
type triggerLog struct {
	first  []models.HoneyTokenTrigger
	latest []models.HoneyTokenTrigger // a ring once full
	oldest int                        // position of the oldest entry in latest
}

// add records a trigger and reports whether an earlier one was discarded for it.
func (l *triggerLog) add(tr models.HoneyTokenTrigger) bool {
	tr.TriggerID = cut(tr.TriggerID, MaxIdentifier)
	tr.UserID = cut(tr.UserID, MaxIdentifier)
	tr.TenantID = cut(tr.TenantID, MaxIdentifier)
	tr.SourceIP = cut(tr.SourceIP, MaxIdentifier)
	tr.EventID = cut(tr.EventID, MaxIdentifier)
	switch {
	case len(l.first) < FirstTriggersKept:
		l.first = append(l.first, tr)
	case len(l.latest) < LatestTriggersKept:
		l.latest = append(l.latest, tr)
	default:
		l.latest[l.oldest] = tr
		l.oldest = (l.oldest + 1) % LatestTriggersKept
		return true
	}
	return false
}

// appendTo appends the kept triggers, oldest first.
func (l *triggerLog) appendTo(out []models.HoneyTokenTrigger) []models.HoneyTokenTrigger {
	out = append(out, l.first...)
	out = append(out, l.latest[l.oldest:]...)
	return append(out, l.latest[:l.oldest]...)
}
