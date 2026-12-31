package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// ============================================================
//  Offline ASN database (GeoLite2-ASN.mmdb)
// ============================================================

var asnDBPath string

var errNotInASNDB = errors.New("the address is not in the ASN database")

// openASN opens the offline ASN database. Without one it returns nil, nil;
// a path the user has set must work.
func openASN() (*mmReader, error) {
	path := asnDBPath
	if path == "" {
		path = os.Getenv("OGEOIP_ASN_DB")
	}
	if path == "" {
		for _, p := range candidatePaths("GeoLite2-ASN.mmdb") {
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				path = p
				break
			}
		}
	}
	if path == "" {
		return nil, nil
	}
	d, err := openMMDB(path)
	if err != nil {
		return nil, fmt.Errorf("ASN database %s: %w", path, err)
	}
	if t := strings.ToUpper(d.databaseType); !strings.Contains(t, "ASN") && !strings.Contains(t, "ISP") {
		return nil, fmt.Errorf("%s is a %s database, not an ASN database", path, d.databaseType)
	}
	return d, nil
}

// offlineASN looks an address up in the offline ASN database.
func offlineASN(d *mmReader, ip net.IP) (*asnInfo, error) {
	rec, bits, err := d.Lookup(ip)
	if err != nil {
		return nil, err
	}
	n := asUint(mapGet(rec, "autonomous_system_number"))
	if n == 0 {
		return nil, errNotInASNDB
	}
	size := 128
	if v4 := ip.To4(); v4 != nil {
		ip, size = v4, 32
	}
	network := net.IPNet{IP: ip.Mask(net.CIDRMask(bits, size)), Mask: net.CIDRMask(bits, size)}
	return &asnInfo{ASN: strconv.FormatUint(n, 10), Prefix: network.String(),
		Name: str(mapGet(rec, "autonomous_system_organization")), offline: true}, nil
}

// findASN prefers the offline database and asks Team Cymru only without one.
func findASN(ip net.IP) (*asnInfo, error) {
	d, err := openASN()
	if err != nil {
		return nil, err
	}
	if d != nil {
		return offlineASN(d, ip)
	}
	return lookupASN(ip)
}
