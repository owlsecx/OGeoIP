package main

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

func uiGeolocate() {
	sectionHeader("Geolocate an IP (offline)")
	db := mustDB()
	if db == nil {
		return
	}
	in := prompt("IP or hostname")
	ip, resolved, err := resolveToIP(in)
	if err != nil {
		errMsg(err.Error())
		return
	}
	fmt.Println()
	if resolved != "" {
		info("Resolved " + resolved + " → " + ip.String())
	}
	sc := classifyScope(ip)
	if !sc.Routable {
		warnMsg("Scope: " + sc.Scope + " — " + sc.Detail + " (no public geolocation)")
		return
	}
	g, err := geolocate(db, ip)
	if err != nil {
		errMsg(err.Error())
		return
	}
	var a *asnInfo
	asn, err := openASN()
	if err != nil {
		warnMsg(err.Error())
	}
	if asn != nil {
		a, err = offlineASN(asn, ip)
	} else if strings.HasPrefix(strings.ToLower(prompt("also look up the ASN online? sends the IP to Team Cymru DNS [y/N]")), "y") {
		a, err = lookupASN(ip)
	}
	if a == nil && err != nil {
		warnMsg("ASN lookup: " + err.Error())
	}
	okMsg("Geolocation for " + ip.String())
	fmt.Println()
	printGeo(g, a)
}

func uiClassify() {
	sectionHeader("Classify IP (scope / reserved)")
	in := prompt("IP address")
	ip := net.ParseIP(in)
	if ip == nil {
		errMsg("not a valid IP literal")
		return
	}
	fmt.Println()
	fam := "IPv6"
	if ip.To4() != nil {
		fam = "IPv4"
	}
	sc := classifyScope(ip)
	kv("Address", ip.String())
	kv("Family", fam)
	kv("Scope", sc.Scope)
	kv("Detail", sc.Detail)
	if sc.Routable {
		okMsg("Publicly routable — eligible for geolocation.")
	} else {
		warnMsg("Not publicly routable — geolocation does not apply.")
	}
}

func uiReverse() {
	sectionHeader("Reverse DNS (PTR)")
	in := prompt("IP address")
	ip := net.ParseIP(in)
	if ip == nil {
		errMsg("not a valid IP literal")
		return
	}
	names, err := net.LookupAddr(ip.String())
	fmt.Println()
	if err != nil && !isNotFound(err) {
		errMsg("rDNS failed: " + err.Error())
		return
	}
	if len(names) == 0 {
		warnMsg("No PTR records.")
		return
	}
	okMsg(fmt.Sprintf("%d PTR record(s):", len(names)))
	for _, n := range names {
		fmt.Println("     " + col(strings.TrimSuffix(n, "."), W))
	}
}

func uiForward() {
	sectionHeader("Forward DNS (A / AAAA)")
	host := prompt("hostname")
	ips, err := net.LookupIP(host)
	fmt.Println()
	if err != nil {
		errMsg(err.Error())
		return
	}
	okMsg(fmt.Sprintf("%d address(es) for %s", len(ips), host))
	fmt.Println()
	rows := [][]string{}
	for _, ip := range ips {
		fam := "IPv6"
		if ip.To4() != nil {
			fam = "IPv4"
		}
		rows = append(rows, []string{fam, ip.String(), classifyScope(ip).Scope})
	}
	table([]string{"Family", "Address", "Scope"}, rows)
}

func uiASN() {
	sectionHeader("ASN / BGP prefix (Team Cymru DNS)")
	in := prompt("IP address")
	ip, _, err := resolveToIP(in)
	if err != nil {
		errMsg(err.Error())
		return
	}
	fmt.Println()
	if !classifyScope(ip).Routable {
		warnMsg("Non-routable address — no ASN.")
		return
	}
	info("Querying asn.cymru.com for " + ip.String() + " …")
	a, err := lookupASN(ip)
	if errors.Is(err, errNoASN) {
		warnMsg(err.Error())
		return
	}
	if err != nil {
		errMsg("ASN lookup failed: " + err.Error())
		return
	}
	fmt.Println()
	rows := [][]string{}
	if a.Name != "" {
		rows = append(rows, []string{"AS" + a.ASN, a.Name})
	} else {
		rows = append(rows, []string{"AS" + a.ASN, "(name unavailable)"})
	}
	table([]string{"ASN", "Holder"}, rows)
	kv("BGP prefix", a.Prefix)
	kv("Country", a.Country)
	kv("Registry", strings.TrimSpace(a.Registry+" "+a.AllocAt))
}

func uiBulk() {
	sectionHeader("Bulk geolocate (offline, no rate limit)")
	db := mustDB()
	if db == nil {
		return
	}
	info("Enter IPs separated by comma / space / newline. Blank line ends input.")
	var all []string
	for {
		line := prompt("IPs")
		if strings.TrimSpace(line) == "" {
			break
		}
		all = append(all, line)
	}
	targets := splitList(strings.Join(all, " "))
	if len(targets) == 0 {
		warnMsg("Nothing to do.")
		return
	}
	fmt.Println()
	asn, err := openASN()
	if err != nil {
		warnMsg(err.Error())
	}
	table(bulkTable(lookupAll(db, asn, asList(targets)), asn != nil))
}

func splitList(s string) []string {
	f := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ';'
	})
	return f
}

// bulkTable gives the headers and one row per address.
func bulkTable(results []GeoResult, withASN bool) ([]string, [][]string) {
	headers := []string{"IP", "CC", "City", "Region", "Scope"}
	if withASN {
		headers = append(headers, "Network")
	}
	rows := [][]string{}
	for _, g := range results {
		var row []string
		code, _ := g.country()
		switch {
		case g.Scope == "":
			row = []string{g.IP, col("INVALID", R), "", "", ""}
		case !g.public:
			row = []string{g.IP, "—", "", "", g.Scope}
		case g.Error != "":
			row = []string{g.IP, col("ERR", R), g.Error, "", ""}
		case !g.Found:
			row = []string{g.IP, "?", "(not in DB)", "", g.Scope}
		default:
			region := ""
			if len(g.Subdivisions) > 0 {
				region = g.Subdivisions[0]
			}
			row = []string{g.IP, code, trunc(g.City, 20), trunc(region, 18), g.Scope}
		}
		if withASN && g.ASN != nil {
			row = append(row, trunc("AS"+g.ASN.ASN+" "+g.ASN.Name, 34))
		}
		rows = append(rows, row)
	}
	return headers, rows
}

func uiDBInfo() {
	sectionHeader("Database information")
	path, err := findDB(dbPath)
	if err != nil {
		errMsg(err.Error())
		return
	}
	db, err := openMMDB(path)
	if err != nil {
		errMsg(err.Error())
		return
	}
	kv("Path", path)
	kv("Type", db.databaseType)
	kv("Description", db.description)
	kv("Built", epoch(db.buildEpoch))
	kv("IP version", "IPv"+strconv.Itoa(db.ipVersion))
	kv("Record size", strconv.Itoa(int(db.recordSize))+"-bit")
	kv("Nodes", strconv.FormatUint(uint64(db.nodeCount), 10))
	kv("Tree size", humanBytes(db.searchTreeSize))
	kv("File size", humanBytes(uint(len(db.buf))))
	kv("Languages", strings.Join(db.languages, ", "))
}

type action struct {
	name string
	desc string
	fn   func()
}

var tuiActions = []action{
	{"Geolocate IP", "Offline MMDB lookup, ASN on request", uiGeolocate},
	{"Classify IP", "Scope / reserved-range analysis", uiClassify},
	{"Reverse DNS", "PTR records for an IP", uiReverse},
	{"Forward DNS", "A / AAAA records for a host", uiForward},
	{"ASN lookup", "AS number + BGP prefix (Cymru)", uiASN},
	{"Bulk geolocate", "Many IPs, offline, no limit", uiBulk},
	{"Database info", "Metadata of the loaded MMDB", uiDBInfo},
	{"Log file", "Who is in a log: countries, networks", uiLogFile},
}

func mainMenu() {
	for {
		clear()
		banner()
		fmt.Println("  " + col("⬡  Main Menu", B+CY))
		fmt.Println()
		for i, a := range tuiActions {
			fmt.Println("  " + col(pad(fmt.Sprintf("[%d]", i+1), 4), CY+B) + "  " +
				col(pad(a.name, 18), W) + col("─ "+a.desc, DIM))
		}
		fmt.Println()
		fmt.Println("  " + col(pad("[H]", 4), YLW+B) + "  " + col(pad("Help & Usage", 18), W) + col("─ How to use, every option, CLI flags & examples", DIM))
		fmt.Println("  " + col(pad("[0]", 4), R+B) + "  " + col(pad("Exit", 18), W) + col("─ Quit "+APPNAME, DIM))
		fmt.Println()
		rule()
		c := strings.TrimLeft(prompt("Select option"), "0")
		if c == "" {
			clear()
			okMsg("Goodbye.")
			return
		}
		if strings.EqualFold(c, "h") || strings.EqualFold(c, "help") || c == "?" {
			tuiHelp()
			continue
		}
		n, err := strconv.Atoi(c)
		if err != nil || n < 1 || n > len(tuiActions) {
			errMsg("Unknown option")
			pause()
			continue
		}
		clear()
		banner()
		tuiActions[n-1].fn()
		pause()
	}
}
