package honeytoken

import (
	"sync"
	"testing"

	"github.com/zafrem/bastion-tracker/internal/store"
)

// Tokens are created from concurrent API requests; each needs its own ID.
func TestCreate_ConcurrentTokensGetDistinctIDs(t *testing.T) {
	m := New(store.New(10))
	var wg sync.WaitGroup
	for range 200 {
		wg.Add(1)
		go func() { defer wg.Done(); m.Create("n", "d", "l", "email") }()
	}
	wg.Wait()
	if got := len(m.List()); got != 200 {
		t.Errorf("%d tokens listed after creating 200", got)
	}
}
