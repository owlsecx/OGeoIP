package main

import (
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
)

// ============================================================
//  Self-test & demo
// ============================================================

func selftest() int {
	pass, fail := 0, 0
	check := func(name string, cond bool, detail string) {
		if cond {
			pass++
			okMsg(name)
		} else {
			fail++
			errMsg(name + " — " + detail)
		}
	}
	sectionHeader("OGeoIP self-test")

	// Scope classification
	check("10.0.0.1 is private", classifyScope(net.ParseIP("10.0.0.1")).Scope == "private", "")
	check("100.64.0.1 is CGNAT (private)", classifyScope(net.ParseIP("100.64.0.1")).Scope == "private", "")
	check("127.0.0.1 is loopback", classifyScope(net.ParseIP("127.0.0.1")).Scope == "loopback", "")
	check("169.254.1.1 is link-local", classifyScope(net.ParseIP("169.254.1.1")).Scope == "link-local", "")
	check("192.0.2.5 is reserved (TEST-NET)", classifyScope(net.ParseIP("192.0.2.5")).Scope == "reserved", "")
	check("8.8.8.8 is global", classifyScope(net.ParseIP("8.8.8.8")).Routable, "")
	check("2001:db8::1 is reserved (doc)", classifyScope(net.ParseIP("2001:db8::1")).Scope == "reserved", "")
	check("fe80::1 is link-local", classifyScope(net.ParseIP("fe80::1")).Scope == "link-local", "")
	check("2606:4700::1 is global v6", classifyScope(net.ParseIP("2606:4700::1")).Routable, "")

	// Cymru reverse encoding
	check("reverseV4(8.8.4.4)=4.4.8.8", reverseV4(net.ParseIP("8.8.4.4")) == "4.4.8.8", reverseV4(net.ParseIP("8.8.4.4")))

	// MMDB decoder unit tests (synthetic values)
	check("decode uint32", decUint([]byte{0xc2, 0x01, 0x02}) == 0x0102, "")
	check("decode string", decStr([]byte{0x43, 'a', 'b', 'c'}) == "abc", "")
	check("decode true", decBool([]byte{0x01, 0x07}) == true, "")
	check("decode map{k:v}", decMapKV() == "v1", "")
	check("decode double 1.5", decDouble() == 1.5, "")

	// Real DB lookups when available
	if path, err := findDB(dbPath); err == nil {
		if d, err := openMMDB(path); err == nil {
			info("Using DB: " + path)
			g, _ := geolocate(d, net.ParseIP("8.8.8.8"))
			check("8.8.8.8 → US", g.CountryISO == "US", "got "+g.CountryISO)
			// 9.9.9.9/32 has no country, only registered_country=US — exercises
			// exact block resolution and the registered-country fallback.
			g2, _ := geolocate(d, net.ParseIP("9.9.9.9"))
			check("9.9.9.9 → registered US", g2.CountryISO == "" && g2.RegisteredISO == "US", "got iso="+g2.CountryISO+" reg="+g2.RegisteredISO)
			check("8.8.8.8 has coordinates", g.HasLatLon, "")
			check("DB is GeoLite2/GeoIP2 City", strings.Contains(d.databaseType, "City"), d.databaseType)
			check("DB ip_version=6", d.ipVersion == 6, strconv.Itoa(d.ipVersion))
		} else {
			warnMsg("DB present but failed to open: " + err.Error())
		}
	} else {
		info("No MMDB found — skipping live lookup tests (decoder tested synthetically).")
	}

	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("All %d checks passed.", pass))
		return 0
	}
	errMsg(fmt.Sprintf("%d passed, %d failed.", pass, fail))
	return 1
}

// Synthetic decode helpers for self-test (data section with ptrBase 0).
func decUint(b []byte) uint64 {
	d := &decoder{buf: b}
	v, _, _ := d.decode(0)
	if u, ok := v.(uint64); ok {
		return u
	}
	return 0xffffffff
}

func decStr(b []byte) string {
	d := &decoder{buf: b}
	v, _, _ := d.decode(0)
	return str(v)
}

func decBool(b []byte) bool {
	d := &decoder{buf: b}
	v, _, _ := d.decode(0)
	return boolOf(v)
}

func decDouble() float64 {
	// control 0x68 = type 3 (double), size 8; then 8 bytes of 1.5
	var buf []byte
	buf = append(buf, 0x68)
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], math.Float64bits(1.5))
	buf = append(buf, tmp[:]...)
	d := &decoder{buf: buf}
	v, _, _ := d.decode(0)
	return fl(v)
}

func decMapKV() string {
	// map with 1 pair: key "k1" (string len2), value "v1" (string len2)
	b := []byte{0xe1, 0x42, 'k', '1', 0x42, 'v', '1'}
	d := &decoder{buf: b}
	v, _, _ := d.decode(0)
	if m, ok := v.(map[string]interface{}); ok {
		return str(m["k1"])
	}
	return ""
}

func demoRun() int {
	clear()
	banner()
	sectionHeader("Demo — offline geolocation")
	path, err := findDB(dbPath)
	if err != nil {
		warnMsg("No MMDB database found, showing classification only.")
		for _, ip := range []string{"8.8.8.8", "10.0.0.1", "192.0.2.1", "100.64.0.1"} {
			sc := classifyScope(net.ParseIP(ip))
			kv(ip, sc.Scope+" — "+sc.Detail)
		}
		return 0
	}
	d, err := openMMDB(path)
	if err != nil {
		errMsg(err.Error())
		return 1
	}
	info("Database: " + path)
	fmt.Println()
	targets := []string{"8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222"}
	rows := bulkRows(d, targets)
	table([]string{"IP", "CC", "City", "Region", "Scope"}, rows)
	fmt.Println()
	okMsg("All lookups above were resolved offline from the local MMDB.")
	return 0
}
