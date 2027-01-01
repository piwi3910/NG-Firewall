package cli

import (
	"errors"
	"testing"
	"time"
)

func TestMeasured(t *testing.T) {
	defer func(d time.Duration) { pause = d }(pause)
	pause = time.Millisecond
	asked := 0
	get := func() ([]int, error) { asked++; return []int{1, asked}, nil }
	for want, lacks := range map[int]func(int) bool{
		1: func(int) bool { return false },
		3: func(n int) bool { return n == 2 || asked == 1 },
		6: func(int) bool { return true },
	} {
		asked = 0
		if s, err := measured(t.Context(), get, lacks); err != nil || asked != want || len(s) != 2 {
			t.Errorf("asked %d times instead of %d: %v %v", asked, want, s, err)
		}
	}
	if _, err := measured(t.Context(), func() ([]int, error) { return nil, errors.New("no") }, nil); err == nil {
		t.Error("the error is lost")
	}
}
