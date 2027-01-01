package refclock

import (
	"encoding/binary"
	"math"
	"os"
	"testing"
	"time"
)

func TestSample(t *testing.T) {
	// chrony gets the moment in whole microseconds, so the rest moves into the difference.
	b := Sample(time.Unix(100, 2_000_900), 5*time.Microsecond)
	ahead := math.Float64frombits(binary.NativeEndian.Uint64(b[16:]))
	if len(b) != 40 || binary.NativeEndian.Uint64(b) != 100 || binary.NativeEndian.Uint64(b[8:]) != 2000 || math.Abs(ahead-4.1e-6) > 1e-12 {
		t.Errorf("%v, ahead %v", b, ahead)
	}
}

func TestCompare(t *testing.T) {
	d, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, _, err := Compare(d); err == nil {
		t.Error("a device that is not a clock told the time")
	}
}
