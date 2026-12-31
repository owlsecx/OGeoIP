package main

import (
	"net"
	"strings"
)

// ============================================================
//  Scope / reserved-range classification
// ============================================================

type scopeInfo struct {
	Scope    string // global | reserved | private | ...
	Detail   string
	Routable bool
}

var reservedV4 = []struct {
	cidr   string
	detail string
}{
	{"0.0.0.0/8", "this network (RFC 1122)"},
	{"10.0.0.0/8", "private (RFC 1918)"},
	{"100.64.0.0/10", "CGNAT shared (RFC 6598)"},
	{"127.0.0.0/8", "loopback (RFC 1122)"},
	{"169.254.0.0/16", "link-local (RFC 3927)"},
	{"172.16.0.0/12", "private (RFC 1918)"},
	{"192.0.0.0/24", "IETF protocol assignments (RFC 6890)"},
	{"192.0.2.0/24", "documentation TEST-NET-1 (RFC 5737)"},
	{"192.88.99.0/24", "6to4 anycast relay (RFC 7526)"},
	{"192.168.0.0/16", "private (RFC 1918)"},
	{"198.18.0.0/15", "benchmarking (RFC 2544)"},
	{"198.51.100.0/24", "documentation TEST-NET-2 (RFC 5737)"},
	{"203.0.113.0/24", "documentation TEST-NET-3 (RFC 5737)"},
	{"224.0.0.0/4", "multicast (RFC 5771)"},
	{"255.255.255.255/32", "limited broadcast (RFC 919)"}, // before 240/4, which contains it
	{"240.0.0.0/4", "reserved for future use (RFC 1112)"},
}

var reservedV6 = []struct {
	cidr   string
	detail string
}{
	{"::1/128", "loopback (RFC 4291)"},
	{"::/128", "unspecified (RFC 4291)"},
	{"::ffff:0:0/96", "IPv4-mapped (RFC 4291)"},
	{"64:ff9b::/96", "NAT64 well-known (RFC 6052)"},
	{"64:ff9b:1::/48", "NAT64 local-use (RFC 8215)"},
	{"100::/64", "discard-only (RFC 6666)"},
	{"2001::/32", "Teredo tunnelling (RFC 4380)"},
	{"2001:2::/48", "benchmarking (RFC 5180)"},
	{"2001:20::/28", "ORCHIDv2 identifiers (RFC 7343)"},
	{"2001:db8::/32", "documentation (RFC 3849)"},
	{"2002::/16", "6to4 (RFC 3056)"},
	{"3fff::/20", "documentation (RFC 9637)"},
	{"5f00::/16", "segment routing SIDs (RFC 9602)"},
	{"fc00::/7", "unique local (RFC 4193)"},
	{"fe80::/10", "link-local (RFC 4291)"},
	{"fec0::/10", "site-local, deprecated (RFC 3879)"},
	{"ff00::/8", "multicast (RFC 4291)"},
}

func classifyScope(ip net.IP) scopeInfo {
	list := reservedV4
	if ip.To4() == nil {
		list = reservedV6
	}
	for _, r := range list {
		_, n, err := net.ParseCIDR(r.cidr)
		if err == nil && n.Contains(ip) {
			routable := false
			scope := "reserved"
			if strings.Contains(r.detail, "RFC 1918") || strings.Contains(r.detail, "RFC 6598") || strings.Contains(r.detail, "unique local") {
				scope = "private"
			} else if strings.Contains(r.detail, "loopback") {
				scope = "loopback"
			} else if strings.Contains(r.detail, "link-local") {
				scope = "link-local"
			} else if strings.Contains(r.detail, "multicast") {
				scope = "multicast"
			}
			return scopeInfo{Scope: scope, Detail: r.detail, Routable: routable}
		}
	}
	if ip.To4() == nil && ip[0]&0xe0 != 0x20 {
		return scopeInfo{Scope: "reserved", Detail: "outside global unicast 2000::/3 (RFC 4291)"}
	}
	return scopeInfo{Scope: "global", Detail: "global unicast (publicly routable)", Routable: true}
}
