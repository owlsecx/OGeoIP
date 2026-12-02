// ============================================================
//
//	OGeoIP — IP Geolocation · rDNS · ASN (offline MaxMind engine)
//	Author  : khaled.s.haddad
//	Website : owlsec.org
//	Language: Go (stdlib only) — OWL suite
//
//	Geolocates IP addresses fully offline by reading a MaxMind
//	GeoLite2/GeoIP2 .mmdb database directly: a from-scratch MMDB
//	reader (binary search tree + data-section decoder, record
//	sizes 24/28/32, IPv4-in-IPv6 handling) with no third-party
//	libraries and no HTTP geolocation API. Adds scope/reserved
//	classification (RFC 1918/6598/5737/…), forward & reverse DNS,
//	and ASN / BGP-prefix lookups via the Team Cymru DNS service.
//	Country/city data never leaves the machine.
//
// ============================================================
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"time"
)

const APPNAME = "OGeoIP"

const SUITE = "Owl Recon Suite"

const TAGLINE = "IP Geolocation · Offline MaxMind Engine"

const SUBLINE = "MMDB reader · Scope/Reserved · rDNS/Forward · ASN & BGP prefix · Bulk · JSON"

const VERSION = "1.0"

const AUTHOR = "khaled.s.haddad"

const WEBSITE = "owlsec.org"

// ============================================================
//  TUI
// ============================================================

var dbPath string

func mustDB() *mmReader {
	path, err := findDB(dbPath)
	if err != nil {
		errMsg(err.Error())
		info("Place GeoLite2-City.mmdb next to the binary, or run with --db /path.")
		return nil
	}
	db, err := openMMDB(path)
	if err != nil {
		errMsg("open database: " + err.Error())
		return nil
	}
	info(fmt.Sprintf("DB: %s  (%s, built %s)", path, db.databaseType, epoch(db.buildEpoch)))
	return db
}

func epoch(e uint64) string {
	if e == 0 {
		return "unknown"
	}
	return time.Unix(int64(e), 0).UTC().Format("2006-01-02")
}

func humanBytes(n uint) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGT"[exp])
}

// ============================================================
//  CLI / selftest / demo
// ============================================================

func usage() {
	banner()
	sec := func(t string) { fmt.Println("  " + col(t, CY+B)) }
	sec("USAGE")
	fmt.Println("    " + APPNAME + " [flags]            (no flags → interactive TUI)")
	fmt.Println()
	sec("DESCRIPTION")
	fmt.Println("    Offline IP geolocation from a MaxMind GeoLite2-City .mmdb (own reader, no API,")
	fmt.Println("    no rate limit), IP scope classification, and ASN / BGP prefix via Team Cymru DNS.")
	fmt.Println()
	sec("LOOKUP")
	fmt.Println("    --ip IP|HOST      geolocate one IP or hostname (offline)")
	fmt.Println("    --bulk LIST       comma / space separated IPs, one table row each")
	fmt.Println("    --classify IP     print scope / reserved-range classification and exit")
	fmt.Println("    --asn             also resolve ASN + BGP prefix (needs DNS)")
	fmt.Println("    --lang CODE       preferred language for place names (default en; de, es, fr,")
	fmt.Println("                      ja, pt-BR, ru, zh-CN when present in the database)")
	fmt.Println()
	sec("DATABASE")
	fmt.Println("    --db PATH         path to GeoLite2-City.mmdb")
	fmt.Println("    --dbinfo          print database metadata and exit")
	fmt.Println("    search order: --db, $OGEOIP_DB, ./GeoLite2-City.mmdb, next to the binary,")
	fmt.Println("                  ~/.local/share/GeoIP, /usr/share/GeoIP, …")
	fmt.Println()
	sec("OUTPUT")
	fmt.Println("    --json            machine-readable JSON output")
	fmt.Println("    --no-color        disable ANSI colour")
	fmt.Println()
	sec("GENERAL")
	fmt.Println("    --demo  --selftest  --version  -h/--help")
	fmt.Println()
	sec("EXAMPLES")
	fmt.Println("    " + APPNAME + " --ip 8.8.8.8")
	fmt.Println("    " + APPNAME + " --ip example.com --asn")
	fmt.Println("    " + APPNAME + " --ip 2001:4860:4860::8888 --lang de")
	fmt.Println("    " + APPNAME + " --bulk \"1.1.1.1,8.8.8.8 9.9.9.9\" --json > geo.json")
	fmt.Println("    " + APPNAME + " --bulk \"$(cut -d' ' -f1 access.log | sort -u | tr '\\n' ' ')\"")
	fmt.Println("    " + APPNAME + " --classify 100.64.1.1")
	fmt.Println("    " + APPNAME + " --db ~/geoip/GeoLite2-City.mmdb --dbinfo")
	fmt.Println("    export OGEOIP_DB=~/geoip/GeoLite2-City.mmdb   # set once, then omit --db")
	fmt.Println()
	rule()
}

func main() { os.Exit(run()) }

func run() int {
	fs := flag.NewFlagSet(APPNAME, flag.ContinueOnError)
	fs.Usage = usage
	var (
		ipFlag    = fs.String("ip", "", "")
		bulkFlag  = fs.String("bulk", "", "")
		classFlag = fs.String("classify", "", "")
		asnFlag   = fs.Bool("asn", false, "")
		db        = fs.String("db", "", "")
		lang      = fs.String("lang", "en", "")
		jsonOut   = fs.Bool("json", false, "")
		dbinfo    = fs.Bool("dbinfo", false, "")
		nocol     = fs.Bool("no-color", false, "")
		self      = fs.Bool("selftest", false, "")
		demo      = fs.Bool("demo", false, "")
		ver       = fs.Bool("version", false, "")
	)
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *nocol {
		noColor = true
	}
	if *ver {
		fmt.Printf("%s %s\n", APPNAME, VERSION)
		return 0
	}
	if *lang != "" {
		langPreference = []string{*lang, "en"}
	}
	dbPath = *db
	if *self {
		return selftest()
	}
	if *demo {
		return demoRun()
	}

	fail := func(err error) int { errMsg(err.Error()); return 1 }

	if *classFlag != "" {
		ip := net.ParseIP(*classFlag)
		if ip == nil {
			return fail(fmt.Errorf("not a valid IP: %s", *classFlag))
		}
		sc := classifyScope(ip)
		if *jsonOut {
			emitJSON(map[string]interface{}{"ip": ip.String(), "scope": sc.Scope, "detail": sc.Detail, "routable": sc.Routable})
			return 0
		}
		kv("Address", ip.String())
		kv("Scope", sc.Scope)
		kv("Detail", sc.Detail)
		return 0
	}

	if *dbinfo {
		path, err := findDB(dbPath)
		if err != nil {
			return fail(err)
		}
		d, err := openMMDB(path)
		if err != nil {
			return fail(err)
		}
		if *jsonOut {
			emitJSON(map[string]interface{}{
				"path": path, "type": d.databaseType, "built": epoch(d.buildEpoch),
				"ip_version": d.ipVersion, "record_size": d.recordSize,
				"nodes": d.nodeCount, "languages": d.languages,
			})
			return 0
		}
		uiDBInfo()
		return 0
	}

	if *bulkFlag != "" {
		path, err := findDB(dbPath)
		if err != nil {
			return fail(err)
		}
		d, err := openMMDB(path)
		if err != nil {
			return fail(err)
		}
		targets := splitList(*bulkFlag)
		if *jsonOut {
			var out []GeoResult
			for _, t := range targets {
				ip := net.ParseIP(t)
				if ip == nil {
					continue
				}
				g, _ := geolocate(d, ip)
				g.IP = t
				out = append(out, g)
			}
			emitJSON(out)
			return 0
		}
		table([]string{"IP", "CC", "City", "Region", "Scope"}, bulkRows(d, targets))
		return 0
	}

	if *ipFlag != "" {
		return cliGeolocate(*ipFlag, *asnFlag, *jsonOut)
	}

	// No action flags → interactive menu.
	mainMenu()
	return 0
}

func cliGeolocate(target string, withASN, jsonOut bool) int {
	ip, resolved, err := resolveToIP(target)
	if err != nil {
		errMsg(err.Error())
		return 1
	}
	sc := classifyScope(ip)
	var a *asnInfo
	var g GeoResult
	if sc.Routable {
		path, err := findDB(dbPath)
		if err != nil {
			errMsg(err.Error())
			return 1
		}
		d, err := openMMDB(path)
		if err != nil {
			errMsg(err.Error())
			return 1
		}
		g, err = geolocate(d, ip)
		if err != nil {
			errMsg(err.Error())
			return 1
		}
		if withASN {
			a, _ = lookupASN(ip)
		}
	} else {
		g.IP = ip.String()
	}
	if jsonOut {
		m := map[string]interface{}{"geo": g, "scope": sc.Scope, "scope_detail": sc.Detail}
		if a != nil {
			m["asn"] = a
		}
		emitJSON(m)
		return 0
	}
	if resolved != "" {
		info("Resolved " + resolved + " → " + ip.String())
	}
	if !sc.Routable {
		warnMsg("Scope: " + sc.Scope + " — " + sc.Detail)
		return 0
	}
	okMsg("Geolocation for " + ip.String())
	fmt.Println()
	printGeo(g, a)
	return 0
}

func emitJSON(v interface{}) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}
