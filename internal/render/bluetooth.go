package render

import (
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

const (
	// BluetoothUnit runs BlueZ, and starts the two units that containers reach it through.
	BluetoothUnit = "kvguard-bluetooth.service"
	// BluetoothDir has the D-Bus socket for containers.
	BluetoothDir = "/run/kvguard-bluetooth"
	// BluetoothSocket is its name in there, which is that of an ordinary system.
	BluetoothSocket = "system_bus_socket"
)

// bluetooth runs BlueZ while a container uses an adapter. The adapters are of no use
// inside a container, because Linux has Bluetooth only in its first network namespace.
func bluetooth(r *Rendered, c model.Config, _ objects.Contents) {
	if model.UsesBluetooth(c) {
		r.Units = append(r.Units, Unit{Name: BluetoothUnit, Optional: true})
	}
}
