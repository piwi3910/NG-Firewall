package auth

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Guesses that arrive together must not get more answers than those that come
// one after the other.
func TestGuessesAtOnceCountToo(t *testing.T) {
	a := start(t, api.Provider{Name: "company", Type: api.ProviderTypeOidc, Issuer: model.Ptr("https://login.example.com"), ClientId: model.Ptr("x"), ClientSecret: model.Ptr("y")}, nil)
	var wrong, blocked atomic.Int32
	var all sync.WaitGroup
	for range 40 {
		all.Go(func() {
			switch _, err := a.Check("203.0.113.9", "admin", "a wrong password", ""); {
			case errors.Is(err, ErrWrong):
				wrong.Add(1)
			case errors.Is(err, ErrBlocked):
				blocked.Add(1)
			default:
				t.Error("unexpected:", err)
			}
		})
	}
	all.Wait()
	if wrong.Load() != maxFailures || blocked.Load() != 40-maxFailures {
		t.Errorf("%d guesses were answered and %d refused", wrong.Load(), blocked.Load())
	}
	if len(a.trying) != 0 {
		t.Error("attempts that ended are still counted")
	}
	// Somebody elsewhere is not affected.
	if err := a.CheckPassword("203.0.113.10", "admin", "wrong as well"); !errors.Is(err, ErrWrong) {
		t.Error("another address:", err)
	}
}
