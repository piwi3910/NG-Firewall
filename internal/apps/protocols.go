package apps

import (
	"bytes"
	"encoding/binary"
	"slices"
)

// The functions in this file recognize protocols by their first data. They
// return "" for data that is something else or not complete yet. What does not
// tell enough by itself also needs the usual port.

// tcpClient looks at what a client sends first.
func tcpClient(port uint16, b []byte) string {
	n := len(b)
	has := func(s string) bool { return bytes.HasPrefix(b, []byte(s)) }
	be16 := func(at int) int { return int(binary.BigEndian.Uint16(b[at:])) }
	be32 := func(at int) uint32 { return binary.BigEndian.Uint32(b[at:]) }
	le32 := func(at int) uint32 { return binary.LittleEndian.Uint32(b[at:]) }
	// Names of protocols at the start.
	for _, p := range []struct{ start, app string }{
		{"AMQP", "amqp"}, {"@RSYNCD:", "rsync"}, {"NICK ", "irc"}, {"CAP LS", "irc"}, {"<stream:stream", "xmpp"},
		{"REDQ", "spice"}, {"\x7f\x7fICA\x00", "citrix"}, {"HELF", "opc-ua"}, {"ZBXD", "zabbix"}, {"\x0bMSH|", "hl7"},
		{"\x1b%-12345X", "printing"}, {"@PJL", "printing"}, {"%!PS", "printing"}, {"CNXN", "adb"},
		{"\xf9\xbe\xb4\xd9", "bitcoin"}, {"WA\x05", "whatsapp"}, {"WA\x06", "whatsapp"}, {"ED\x00\x01", "whatsapp"},
		{"l\x00\x0b\x00", "x11"}, {"B\x00\x00\x0b", "x11"},
	} {
		if has(p.start) {
			return p.app
		}
	}
	if n >= 4 && b[0] == '{' && (bytes.Contains(b, []byte(`"mining.`)) || bytes.Contains(b, []byte(`"eth_submitLogin"`)) ||
		bytes.Contains(b, []byte(`"login"`)) && bytes.Contains(b, []byte(`"agent"`)) && bytes.Contains(b, []byte(`"pass"`))) {
		return "crypto-mining"
	}
	if has("<?xml") && (bytes.Contains(b, []byte("jabber:")) || bytes.Contains(b, []byte("<stream:stream"))) {
		return "xmpp"
	}
	if n >= 5 && b[0] == '*' && b[1] >= '1' && b[1] <= '9' && bytes.HasPrefix(bytes.TrimLeft(b[1:], "0123456789"), []byte("\r\n$")) {
		return "redis"
	}
	if n >= 8 && bytes.HasPrefix(b[4:], []byte("git-")) {
		return "git"
	}
	if n >= 8 && (be32(0) == 8 && (be32(4) == 80877103 || be32(4) == 80877104) || int(be32(0)) == n && be32(4) == 196608) {
		return "postgresql"
	}
	if n >= 16 && le32(0) >= 16 && le32(0) < 1<<20 && le32(8) == 0 && slices.Contains([]uint32{2004, 2012, 2013}, le32(12)) {
		return "mongodb"
	}
	if n >= 8 && b[0] == 0x12 && b[1] == 1 && be16(2) == n && be16(4) == 0 {
		return "mssql"
	}
	if n >= 12 && be16(2) == 0 && b[4] == 1 && b[5] == 0 && (bytes.Contains(b, []byte("(CONNECT_DATA")) || bytes.Contains(b, []byte("(DESCRIPTION"))) {
		return "oracle-db"
	}
	if isLDAP(b) {
		return "ldap"
	}
	if port == 88 && n > 5 && int(be32(0)) == n-4 && isKerberos(b[4:]) {
		return "kerberos"
	}
	if n >= 16 && b[0] == 5 && b[1] == 0 && b[2] == 11 && b[4] == 0x10 {
		return "msrpc"
	}
	if n >= 28 && b[0]&0x80 != 0 && isNFS(b[4:]) {
		return "nfs"
	}
	if n >= 19 && bytes.Equal(b[:16], bytes.Repeat([]byte{0xff}, 16)) && b[18] == 1 {
		return "bgp"
	}
	if n >= 12 && be32(4) == 0x1a2b3c4d {
		return "pptp"
	}
	if n >= 10 && b[0] == 5 && b[1] == 0x64 {
		return "dnp3"
	}
	if n >= 74 && b[0] == 1 && b[1] == 0 && int(be32(2))+6 >= n && be16(6)&1 == 1 && be16(8) == 0 {
		return "dicom"
	}
	switch port {
	case 49:
		if n >= 12 && b[0]&0xf0 == 0xc0 && b[1] >= 1 && b[1] <= 3 {
			return "tacacs"
		}
	case 102:
		if n >= 6 && b[0] == 3 && b[1] == 0 && b[5] == 0xe0 {
			return "s7"
		}
	case 139:
		if n >= 4 && b[0] == 0x81 {
			return "netbios"
		}
	case 502:
		if n >= 8 && be16(2) == 0 && be16(4) == n-6 {
			return "modbus"
		}
	case 514, 601:
		if isSyslog(b) {
			return "syslog"
		}
	case 515:
		if n >= 3 && b[0] == 2 && b[n-1] == '\n' {
			return "printing"
		}
	case 1720:
		if n >= 5 && b[0] == 3 && b[1] == 0 && b[4] == 8 {
			return "h323"
		}
	case 2404:
		if n >= 6 && b[0] == 0x68 && int(b[1])+2 == n {
			return "iec-104"
		}
	case 3260:
		if n >= 48 && b[0]&0x3f == 3 {
			return "iscsi"
		}
	case 5555:
		if has("host:") {
			return "adb"
		}
	case 5938:
		if has("\x17\x24") {
			return "teamviewer"
		}
	case 9042:
		if n >= 9 && b[0] >= 3 && b[0] <= 5 && (b[4] == 1 || b[4] == 5) {
			return "cassandra"
		}
	case 9092:
		if n >= 14 && int(be32(0)) == n-4 && (be16(4) == 18 || be16(4) == 3) {
			return "kafka"
		}
	case 11211:
		for _, w := range []string{"get ", "gets ", "set ", "stats", "version", "add ", "delete ", "\x80"} {
			if has(w) {
				return "memcached"
			}
		}
	case 25565:
		if n >= 5 && b[1] == 0 && int(b[0]) < 0x80 && int(b[0])+1 <= n || has("\xfe\x01") {
			return "minecraft"
		}
	case 44818:
		if n >= 24 && b[1] == 0 && (b[0] == 0x65 || b[0] == 0x63 || b[0] == 4) {
			return "ethernet-ip"
		}
	}
	// Few bytes, so only when nothing else fits. The methods are no sign-in,
	// Kerberos, a password or a private one.
	if n >= 3 && b[0] == 5 && int(b[1]) == n-2 && !slices.ContainsFunc(b[2:], func(m byte) bool { return m > 3 && m < 0x80 }) {
		return "socks"
	}
	if n >= 9 && b[0] == 4 && (b[1] == 1 || b[1] == 2) && be16(2) > 0 && b[n-1] == 0 {
		return "socks"
	}
	return ""
}

// tcpServer looks at the greeting of a server that speaks first.
func tcpServer(port uint16, b []byte) string {
	n := len(b)
	has := func(s string) bool { return bytes.HasPrefix(b, []byte(s)) }
	switch {
	case n >= 7 && b[3] == 0 && (b[4] == 10 && b[5] >= '1' && b[5] <= '9' || b[4] == 0xff) && int(b[0])|int(b[1])<<8|int(b[2])<<16 == n-4:
		return "mysql"
	case has("INFO {") && bytes.Contains(b, []byte(`"server_id"`)):
		return "nats"
	case has("@RSYNCD:"):
		return "rsync"
	case has("( success ( "):
		return "svn"
	case has("\x7f\x7fICA\x00"):
		return "citrix"
	case (port == 119 || port == 433) && (has("200 ") || has("201 ")):
		return "nntp"
	case port == 6667 && (has(":") || has("NOTICE ")):
		return "irc"
	}
	return ""
}

// udpProtocol looks at the first packet of a client.
func udpProtocol(port uint16, b []byte) string {
	n := len(b)
	has := func(s string) bool { return bytes.HasPrefix(b, []byte(s)) }
	be16 := func(at int) int { return int(binary.BigEndian.Uint16(b[at:])) }
	switch {
	case has("M-SEARCH * HTTP/") || has("NOTIFY * HTTP/"):
		return "device-discovery"
	case has("\xff\xff\xff\xffTSource Engine Query") || has("VS01"):
		return "steam"
	case isLDAP(b):
		return "ldap"
	case n >= 24 && isNFS(b):
		return "nfs"
	}
	switch port {
	case 67:
		if n >= 240 && b[0] == 1 && binary.BigEndian.Uint32(b[236:]) == 0x63825363 {
			return "dhcp"
		}
	case 547:
		if n >= 4 && (b[0] >= 1 && b[0] <= 13) {
			return "dhcp"
		}
	case 69:
		if n >= 6 && b[0] == 0 && (b[1] == 1 || b[1] == 2) && b[n-1] == 0 {
			return "tftp"
		}
	case 88:
		if isKerberos(b) {
			return "kerberos"
		}
	case 137:
		if n >= 50 && be16(4) == 1 {
			return "netbios"
		}
	case 138:
		if n >= 14 && b[0] >= 0x10 && b[0] <= 0x16 {
			return "netbios"
		}
	case 161, 162:
		// A sequence that starts with the version.
		if i := berHeader(b, 0x30); i > 0 && n >= i+3 && b[i] == 2 && b[i+1] == 1 && b[i+2] <= 3 {
			return "snmp"
		}
	case 514:
		if isSyslog(b) {
			return "syslog"
		}
	case 1645, 1646, 1812, 1813:
		if n >= 20 && be16(2) == n {
			return "radius"
		}
	case 1701:
		if n >= 12 && b[0]&0x80 != 0 && b[1]&15 == 2 {
			return "l2tp"
		}
	case 2055, 4739, 9995, 9996:
		if n >= 16 && b[0] == 0 && (b[1] == 5 || b[1] == 9 || b[1] == 10) {
			return "netflow"
		}
	case 6343:
		if n >= 28 && binary.BigEndian.Uint32(b) == 5 {
			return "netflow"
		}
	case 3671:
		if n >= 6 && b[0] == 6 && b[1] == 0x10 && be16(4) == n {
			return "knx"
		}
	case 4569:
		if n >= 12 && b[0]&0x80 != 0 && b[10] == 6 {
			return "iax"
		}
	case 4789:
		if n >= 8 && b[0] == 8 && b[7] == 0 {
			return "vxlan"
		}
	case 6081:
		if n >= 8 && b[0]&0xc0 == 0 && be16(2) == 0x6558 {
			return "vxlan"
		}
	case 5353, 5355:
		if n >= 12 {
			return "device-discovery"
		}
	case 5683:
		if n >= 4 && b[0]>>6 == 1 && b[0]&15 <= 8 {
			return "coap"
		}
	case 9993:
		if n >= 28 {
			return "zerotier"
		}
	case 47808:
		if n >= 4 && b[0] == 0x81 && be16(2) == n {
			return "bacnet"
		}
	}
	return ""
}

// berHeader returns where the content of an element with this tag starts, or 0.
func berHeader(b []byte, tag byte) int {
	if len(b) < 2 || b[0] != tag {
		return 0
	}
	if b[1] < 0x80 {
		return 2
	}
	if k := int(b[1] & 0x7f); k >= 1 && k <= 4 && len(b) > 2+k {
		return 2 + k
	}
	return 0
}

// isLDAP finds a message with a number and a request to sign in, to search or
// for an extension such as encryption.
func isLDAP(b []byte) bool {
	i := berHeader(b, 0x30)
	if i == 0 || len(b) < i+3 || b[i] != 2 || b[i+1] < 1 || b[i+1] > 4 {
		return false
	}
	i += 2 + int(b[i+1])
	return len(b) > i+1 && (b[i] == 0x60 || b[i] == 0x63 || b[i] == 0x77)
}

// isKerberos finds a request for a ticket.
func isKerberos(b []byte) bool {
	return berHeader(b, 0x6a) > 0 || berHeader(b, 0x6c) > 0
}

// isNFS finds a call of the file service, or of those that belong to it.
func isNFS(b []byte) bool {
	if len(b) < 20 || binary.BigEndian.Uint32(b[4:]) != 0 || binary.BigEndian.Uint32(b[8:]) != 2 {
		return false
	}
	return slices.Contains([]uint32{100000, 100003, 100005, 100021, 100227}, binary.BigEndian.Uint32(b[12:]))
}

// isSyslog finds the priority in front of a message.
func isSyslog(b []byte) bool {
	if len(b) < 4 || b[0] != '<' {
		return false
	}
	i := bytes.IndexByte(b[:min(len(b), 5)], '>')
	return i > 1 && len(bytes.Trim(b[1:i], "0123456789")) == 0
}
