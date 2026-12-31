package main

import (
	"cmp"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ============================================================
//  Many addresses: statistics and reports
// ============================================================

// lookupAll geolocates a list; asn may be nil.
func lookupAll(d, asn *mmReader, list []addrHits) []GeoResult {
	out := make([]GeoResult, 0, len(list))
	for _, t := range list {
		var g GeoResult
		if ip := net.ParseIP(t.IP); ip == nil {
			g.Error = "not a valid IP address"
		} else {
			sc := classifyScope(ip)
			if sc.Routable {
				var err error
				if g, err = geolocate(d, ip); err != nil {
					g.Error = err.Error()
				}
				if asn != nil {
					g.ASN, _ = offlineASN(asn, ip)
				}
			}
			g.Scope, g.public = sc.Scope, sc.Routable
		}
		g.IP, g.Hits = t.IP, t.Hits
		out = append(out, g)
	}
	return out
}

func asList(targets []string) []addrHits {
	var out []addrHits
	for _, t := range targets {
		out = append(out, addrHits{IP: t})
	}
	return out
}

// country is the ISO code and name an address counts under.
func (g GeoResult) country() (string, string) {
	switch {
	case g.Error != "":
		return "", "Not looked up"
	case !g.public:
		return "", "Private or reserved"
	case g.CountryISO != "":
		return g.CountryISO, cmp.Or(g.Country, g.CountryISO)
	case g.RegisteredISO != "":
		return g.RegisteredISO, cmp.Or(g.RegisteredCountry, g.RegisteredISO)
	}
	return "", "Unknown"
}

// network is the AS number and holder an address counts under.
func (g GeoResult) network() (string, string) {
	if g.ASN != nil {
		return "AS" + g.ASN.ASN, g.ASN.Name
	}
	if g.Error == "" && !g.public {
		return "", "Private or reserved"
	}
	return "", "Unknown"
}

type statRow struct {
	Code      string `json:"code"`
	Name      string `json:"name"`
	Addresses int    `json:"addresses"`
	Hits      int    `json:"hits"`
}

func countBy(results []GeoResult, key func(GeoResult) (string, string)) []statRow {
	index := map[string]int{}
	rows := []statRow{}
	for _, g := range results {
		code, name := key(g)
		k := cmp.Or(code, "?"+name)
		i, ok := index[k]
		if !ok {
			i = len(rows)
			index[k] = i
			rows = append(rows, statRow{Code: code, Name: name})
		}
		rows[i].Addresses++
		rows[i].Hits += max(1, g.Hits) // a plain list counts every address once
	}
	slices.SortFunc(rows, func(a, b statRow) int {
		return cmp.Or(cmp.Compare(b.Hits, a.Hits), cmp.Compare(b.Addresses, a.Addresses), cmp.Compare(a.Name, b.Name))
	})
	return rows
}

// geoReport is everything the outputs need; Scan is nil for a plain list.
type geoReport struct {
	Scan      *logScan
	Results   []GeoResult
	Countries []statRow
	Networks  []statRow // only with an ASN database
	Hits      int
}

func newReport(d, asn *mmReader, list []addrHits, scan *logScan) *geoReport {
	rep := &geoReport{Scan: scan, Results: lookupAll(d, asn, list)}
	rep.Countries = countBy(rep.Results, GeoResult.country)
	if asn != nil {
		rep.Networks = countBy(rep.Results, GeoResult.network)
	}
	for _, c := range rep.Countries {
		rep.Hits += c.Hits
	}
	return rep
}

// known counts the real countries or networks, without "Unknown" and the like.
func known(rows []statRow) int {
	n := 0
	for _, c := range rows {
		if c.Code != "" {
			n++
		}
	}
	return n
}

// jsonValue: a plain list stays a list, a log file adds its statistics.
func (rep *geoReport) jsonValue() interface{} {
	if rep.Scan == nil {
		return rep.Results
	}
	m := map[string]interface{}{
		"files": rep.Scan.Files, "lines": rep.Scan.Lines, "lines_with_addresses": rep.Scan.WithAddrs,
		"addresses": len(rep.Results), "hits": rep.Hits, "countries": rep.Countries, "results": rep.Results,
	}
	if rep.Networks != nil {
		m["networks"] = rep.Networks
	}
	return m
}

func (rep *geoReport) csvText() (string, error) {
	var b strings.Builder
	w := csv.NewWriter(&b)
	w.Write([]string{"ip", "hits", "scope", "country_code", "country", "region", "city", "postal", "latitude",
		"longitude", "accuracy_radius_km", "time_zone", "asn", "network", "organisation", "error"})
	// a spreadsheet must not run a text as a formula
	safe := func(s string) string {
		if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
			return "'" + s
		}
		return s
	}
	num := func(f *float64) string {
		if f == nil {
			return ""
		}
		return strconv.FormatFloat(*f, 'f', -1, 64)
	}
	for _, g := range rep.Results {
		code, name := g.country()
		if code == "" {
			name = ""
		}
		var asn, network, org, radius string
		if g.ASN != nil {
			asn, network, org = g.ASN.ASN, g.ASN.Prefix, g.ASN.Name
		}
		if g.AccuracyRadiusKm > 0 {
			radius = strconv.FormatUint(g.AccuracyRadiusKm, 10)
		}
		w.Write([]string{safe(g.IP), strconv.Itoa(max(1, g.Hits)), g.Scope, code, safe(name),
			safe(strings.Join(g.Subdivisions, " / ")), safe(g.City), safe(g.Postal), num(g.Latitude), num(g.Longitude),
			radius, g.TimeZone, asn, network, safe(org), g.Error})
	}
	w.Flush()
	return b.String(), w.Error()
}

const htmlMaxRows = 5000

func (rep *geoReport) htmlText() string {
	e := html.EscapeString
	list := rep.Scan == nil
	private := 0
	for _, g := range rep.Results {
		if g.Error == "" && !g.public {
			private++
		}
	}
	tiles := [][3]string{{"Addresses", strconv.Itoa(len(rep.Results)), "different ones"}}
	if list {
		tiles[0][2] = "in the list"
	} else {
		tiles = append(tiles, [3]string{"Hits", strconv.Itoa(rep.Hits), "lines per address, added up"})
	}
	tiles = append(tiles, [3]string{"Countries", strconv.Itoa(known(rep.Countries)), ""})
	if rep.Networks != nil {
		tiles = append(tiles, [3]string{"Networks", strconv.Itoa(known(rep.Networks)), "by AS number"})
	}
	tiles = append(tiles, [3]string{"Private or reserved", strconv.Itoa(private), "no public location"})
	body := htmlTiles(tiles)

	var bars []htmlBar
	for _, c := range rep.Countries[:min(15, len(rep.Countries))] {
		bars = append(bars, htmlBar{c.Name, c.Hits})
	}
	unit := "hits"
	if list {
		unit = "addresses"
	}
	body += htmlBars("Top countries by "+unit, bars)
	stats := func(title, code, name string, rows []statRow) string {
		var cells [][]string
		for _, c := range rows {
			cells = append(cells, []string{e(c.Code), e(c.Name), strconv.Itoa(c.Addresses), strconv.Itoa(c.Hits), rep.share(c.Hits)})
		}
		return "<h2>" + title + "</h2>" + htmlTable([]string{code, name, "Addresses", "Hits", "Share"}, cells, false)
	}
	body += stats("Countries", "Code", "Country", rep.Countries)
	if rep.Networks != nil {
		body += stats("Networks", "AS", "Organisation", rep.Networks[:min(htmlMaxRows, len(rep.Networks))])
	}
	var rows [][]string
	for _, g := range rep.Results[:min(htmlMaxRows, len(rep.Results))] {
		_, name := g.country()
		as, org := g.network()
		row := []string{e(g.IP), strconv.Itoa(max(1, g.Hits)), e(name), e(strings.Join(g.Subdivisions, " / ")), e(g.City)}
		if rep.Networks != nil {
			row = append(row, e(strings.TrimSpace(as+" "+org)))
		}
		rows = append(rows, append(row, e(cmp.Or(g.Error, g.Scope))))
	}
	head := []string{"Address", "Hits", "Country", "Region", "City"}
	if rep.Networks != nil {
		head = append(head, "Network")
	}
	body += "<h2>Addresses</h2>"
	if len(rep.Results) > htmlMaxRows {
		body += fmt.Sprintf("<p>The first %d of %d; the CSV and JSON reports hold all of them.</p>", htmlMaxRows, len(rep.Results))
	}
	body += htmlSearch("Filter addresses, places, networks…") + htmlTable(append(head, "Scope"), rows, true)

	title, meta := "geolocation of an address list", [][2]string{{"Date", time.Now().Format("2006-01-02 15:04")}}
	if !list {
		title = "addresses in log files"
		meta = append(meta, [2]string{"Files", strings.Join(rep.Scan.Files, ", ")},
			[2]string{"Lines", fmt.Sprintf("%d, %d of them with an address", rep.Scan.Lines, rep.Scan.WithAddrs)})
	}
	return htmlPage(APPNAME, VERSION, AUTHOR+" · "+WEBSITE, title, meta, body, "IP locations are approximate")
}

func (rep *geoReport) share(hits int) string {
	return fmt.Sprintf("%.1f%%", float64(hits)*100/float64(max(1, rep.Hits)))
}

// reportKind is the format a file name asks for, "" when it is not known.
func reportKind(path string) string {
	switch ext := strings.ToLower(filepath.Ext(path)); ext {
	case ".html", ".csv", ".json":
		return ext[1:]
	}
	return ""
}

func (rep *geoReport) save(path string) error {
	var text string
	var err error
	switch reportKind(path) {
	case "html":
		text = rep.htmlText()
	case "csv":
		text, err = rep.csvText()
	case "json":
		var b []byte
		b, err = json.MarshalIndent(rep.jsonValue(), "", "  ")
		text = string(b) + "\n"
	default:
		err = errors.New("the report name must end in .html, .csv or .json")
	}
	if err == nil {
		err = os.MkdirAll(filepath.Dir(path), 0o755)
	}
	if err == nil {
		err = os.WriteFile(path, []byte(text), 0o644)
	}
	return err
}

// print shows the statistics of a log file; top 0 means every row.
func (rep *geoReport) print(top int) {
	kv("Lines", fmt.Sprintf("%d, %d of them with an address", rep.Scan.Lines, rep.Scan.WithAddrs))
	kv("Addresses", strconv.Itoa(len(rep.Results)))
	kv("Countries", strconv.Itoa(known(rep.Countries)))
	limit := func(n int) int {
		if top == 0 {
			return n
		}
		return min(n, top)
	}
	more := func(n int) {
		if n > limit(n) {
			info(fmt.Sprintf("%d more; --top 0 shows all", n-limit(n)))
		}
	}
	stats := func(title string, headers []string, rows []statRow) {
		fmt.Println("\n  " + col(title, CY+B))
		var cells [][]string
		for _, c := range rows[:limit(len(rows))] {
			cells = append(cells, []string{cmp.Or(c.Code, "—"), trunc(c.Name, 34), strconv.Itoa(c.Addresses), strconv.Itoa(c.Hits), rep.share(c.Hits)})
		}
		table(headers, cells)
		more(len(rows))
	}
	stats("COUNTRIES", []string{"CC", "Country", "Addresses", "Hits", "Share"}, rep.Countries)
	if rep.Networks != nil {
		stats("NETWORKS", []string{"AS", "Organisation", "Addresses", "Hits", "Share"}, rep.Networks)
	}
	fmt.Println("\n  " + col("ADDRESSES", CY+B))
	shown := rep.Results[:limit(len(rep.Results))]
	head, rows := bulkTable(shown, rep.Networks != nil)
	for i := range rows {
		rows[i] = append([]string{strconv.Itoa(shown[i].Hits)}, rows[i]...)
	}
	table(append([]string{"Hits"}, head...), rows)
	more(len(rep.Results))
}

// multiFlag collects an option that may be given more than once.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ", ") }

func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

type bulkOptions struct {
	files          []string
	list           string
	asn, json, csv bool
	out            string
	top            int
}

// cliBulk handles --bulk and --file.
func cliBulk(o bulkOptions) error {
	d, err := loadDB()
	if err != nil {
		return err
	}
	var asn *mmReader
	if o.asn {
		if asn, err = openASN(); err != nil {
			return err
		}
		if asn == nil {
			return errors.New("--asn for many addresses needs an offline GeoLite2-ASN.mmdb (set --asn-db or $OGEOIP_ASN_DB)")
		}
	}
	list := asList(splitList(o.list))
	var scan *logScan
	if len(o.files) > 0 {
		if scan, err = scanLogs(o.files); err != nil {
			return err
		}
		list = scan.Found
	}
	rep := newReport(d, asn, list, scan)
	switch {
	case o.out != "":
		if err := rep.save(o.out); err != nil {
			return err
		}
		okMsg("Saved " + o.out)
	case o.json:
		emitJSON(rep.jsonValue())
	case o.csv:
		text, err := rep.csvText()
		if err != nil {
			return err
		}
		fmt.Print(text)
	case scan != nil:
		rep.print(o.top)
	default:
		table(bulkTable(rep.Results, asn != nil))
	}
	return nil
}

func uiLogFile() {
	sectionHeader("Addresses in a log file (offline)")
	db := mustDB()
	if db == nil {
		return
	}
	asn, err := openASN()
	if err != nil {
		warnMsg(err.Error())
	}
	path := strings.Trim(strings.TrimSpace(prompt("Log file (.gz works too)")), "'\"")
	if path == "" || path == "-" {
		warnMsg("Nothing to do.")
		return
	}
	if home, err := os.UserHomeDir(); err == nil && strings.HasPrefix(path, "~/") {
		path = filepath.Join(home, path[2:])
	}
	scan, err := scanLogs([]string{path})
	if err != nil {
		errMsg(err.Error())
		return
	}
	fmt.Println()
	rep := newReport(db, asn, scan.Found, scan)
	rep.print(15)
	fmt.Println()
	out := strings.TrimSpace(prompt("Save as (.html, .csv or .json; blank = no)"))
	if out == "" {
		return
	}
	if err := rep.save(out); err != nil {
		errMsg(err.Error())
		return
	}
	okMsg("Saved " + out)
}
