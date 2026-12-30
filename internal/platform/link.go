// Package platform keeps the containers on Kubernetes equal to the
// configuration: our modules in a protected namespace, the user's in another.
package platform

import (
	"crypto/sha256"
	"fmt"
)

// LinkName is the firewall's end of the cable to a container.
func LinkName(pod string) string {
	return fmt.Sprintf("ctr-%x", sha256.Sum256([]byte(pod)))[:14]
}
