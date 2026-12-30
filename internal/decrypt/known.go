package decrypt

import (
	"crypto/x509"
	"encoding/asn1"
	"slices"
	"strings"
)

// refusing lists services whose apps only accept their own certificates, so
// decrypting them breaks them. Their makers say so for companies that inspect
// traffic, for example https://support.apple.com/101555.
var refusing = []string{
	// Apple: updates, notifications, App Store, iCloud.
	"apple.com", "icloud.com", "icloud-content.com", "mzstatic.com", "itunes.com", "apple-cloudkit.com", "aaplimg.com",
	// Updates and activation of Windows.
	"windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com", "wns.windows.com",
	// Google: Android notifications, Play Store and updates.
	"mtalk.google.com", "play.googleapis.com", "android.clients.google.com", "android.googleapis.com", "gvt1.com", "clients4.google.com",
	// Messengers and meetings.
	"signal.org", "whispersystems.org", "whatsapp.net", "whatsapp.com", "zoom.us",
	// File synchronisation.
	"dropbox.com", "dropboxapi.com",
	// VPN and tunnels.
	"tailscale.com", "argotunnel.com",
}

// covers reports whether host is one of names, or below one of them.
func covers(names []string, host string) bool {
	return slices.ContainsFunc(names, func(n string) bool {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		return host == n || strings.HasSuffix(host, "."+n)
	})
}

// The policy that the CA/Browser Forum gave to extended validation.
var extendedValidation = asn1.ObjectIdentifier{2, 23, 140, 1, 1}

// isExtendedValidation reports whether c is such a certificate for host. That of
// another name does not count, because the client can ask for any.
func isExtendedValidation(c *x509.Certificate, host string) bool {
	return c.VerifyHostname(host) == nil && slices.ContainsFunc(c.PolicyIdentifiers, extendedValidation.Equal)
}
