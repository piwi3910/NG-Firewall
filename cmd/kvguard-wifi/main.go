// Command kvguard-wifi gets a Wi-Fi card ready for hostapd or wpa_supplicant, which
// its service starts next. It ends before they run, so an update of it does not
// cut anybody off. Only follow keeps running, and moves an access point to the
// channel of the client on the same card.
//
//	kvguard-wifi prepare|settle|leave|follow FILE
package main

import (
	"fmt"
	"os"

	"github.com/azrtydxb/Kuvryn-Guard/internal/wifi"
)

func main() {
	do := map[string]func(string) error{"prepare": wifi.Prepare, "settle": wifi.Settle, "leave": wifi.Leave, "follow": wifi.Follow}
	if len(os.Args) != 3 || do[os.Args[1]] == nil {
		fmt.Fprintln(os.Stderr, "usage: kvguard-wifi prepare|settle|leave|follow FILE")
		os.Exit(2)
	}
	if err := do[os.Args[1]](os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
