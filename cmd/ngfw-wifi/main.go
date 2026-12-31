// Command ngfw-wifi gets a Wi-Fi card ready for hostapd or wpa_supplicant, which
// its service starts next. It ends before they run, so an update of it does not
// cut anybody off.
//
//	ngfw-wifi prepare|settle FILE
package main

import (
	"fmt"
	"os"

	"github.com/piwi3910/NG-Firewall/internal/wifi"
)

func main() {
	do := map[string]func(string) error{"prepare": wifi.Prepare, "settle": wifi.Settle}
	if len(os.Args) != 3 || do[os.Args[1]] == nil {
		fmt.Fprintln(os.Stderr, "usage: ngfw-wifi prepare|settle FILE")
		os.Exit(2)
	}
	if err := do[os.Args[1]](os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
