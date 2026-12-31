package main

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// ============================================================
//  Geo record extraction
// ============================================================

type GeoResult struct {
	IP                string   `json:"ip"`
	Found             bool     `json:"found"`
	PrefixLen         int      `json:"network_prefix_bits"`
	ContinentCode     string   `json:"continent_code,omitempty"`
	Continent         string   `json:"continent,omitempty"`
	CountryISO        string   `json:"country_iso,omitempty"`
	Country           string   `json:"country,omitempty"`
	RegisteredISO     string   `json:"registered_country_iso,omitempty"`
	RegisteredCountry string   `json:"registered_country,omitempty"`
	InEU              bool     `json:"country_in_eu,omitempty"`
	Subdivisions      []string `json:"subdivisions,omitempty"`
	City              string   `json:"city,omitempty"`
	Postal            string   `json:"postal,omitempty"`
	Latitude          *float64 `json:"latitude,omitempty"`
	Longitude         *float64 `json:"longitude,omitempty"`
	AccuracyRadiusKm  uint64   `json:"accuracy_radius_km,omitempty"`
	TimeZone          string   `json:"time_zone,omitempty"`
	MetroCode         uint64   `json:"metro_code,omitempty"`
	IsAnonProxy       bool     `json:"is_anonymous_proxy,omitempty"`
	IsSatellite       bool     `json:"is_satellite_provider,omitempty"`
	HasLatLon         bool     `json:"has_lat_lon"`
	Scope             string   `json:"scope,omitempty"` // bulk output only
	Error             string   `json:"error,omitempty"` // bulk output only
	Hits              int      `json:"hits,omitempty"`  // log files only
	ASN               *asnInfo `json:"asn,omitempty"`   // bulk output only
	public            bool
}

func mapGet(m interface{}, keys ...string) interface{} {
	cur := m
	for _, k := range keys {
		mm, ok := cur.(map[string]interface{})
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

func nameOf(node interface{}, langs []string) string {
	names, ok := mapGet(node, "names").(map[string]interface{})
	if !ok {
		return ""
	}
	codes := make([]string, 0, len(names))
	for c := range names {
		codes = append(codes, c)
	}
	sort.Strings(codes) // same record, same answer
	for _, l := range append(append([]string{}, langs...), "en") {
		for _, c := range codes {
			if s, ok := names[c].(string); ok && s != "" && strings.EqualFold(c, l) {
				return s
			}
		}
	}
	for _, c := range codes {
		if s, ok := names[c].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func str(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func fl(v interface{}) float64 {
	if f, ok := v.(float64); ok {
		return f
	}
	return 0
}

func boolOf(v interface{}) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return false
}

func extractGeo(rec interface{}, prefix int, langPref []string) GeoResult {
	g := GeoResult{PrefixLen: prefix}
	if rec == nil {
		return g
	}
	g.Found = true
	langs := langPref
	if cont := mapGet(rec, "continent"); cont != nil {
		g.ContinentCode = str(mapGet(cont, "code"))
		g.Continent = nameOf(cont, langs)
	}
	if c := mapGet(rec, "country"); c != nil {
		g.CountryISO = str(mapGet(c, "iso_code"))
		g.Country = nameOf(c, langs)
		g.InEU = boolOf(mapGet(c, "is_in_european_union"))
	}
	if c := mapGet(rec, "registered_country"); c != nil {
		g.RegisteredISO = str(mapGet(c, "iso_code"))
		g.RegisteredCountry = nameOf(c, langs)
	}
	if subs, ok := mapGet(rec, "subdivisions").([]interface{}); ok {
		for _, s := range subs {
			if n := nameOf(s, langs); n != "" {
				g.Subdivisions = append(g.Subdivisions, n)
			}
		}
	}
	if city := mapGet(rec, "city"); city != nil {
		g.City = nameOf(city, langs)
	}
	if p := mapGet(rec, "postal", "code"); p != nil {
		g.Postal = str(p)
	}
	if loc := mapGet(rec, "location"); loc != nil {
		g.AccuracyRadiusKm = asUint(mapGet(loc, "accuracy_radius"))
		g.TimeZone = str(mapGet(loc, "time_zone"))
		g.MetroCode = asUint(mapGet(loc, "metro_code"))
		if mapGet(loc, "latitude") != nil && mapGet(loc, "longitude") != nil {
			lat, lon := fl(mapGet(loc, "latitude")), fl(mapGet(loc, "longitude"))
			g.Latitude, g.Longitude, g.HasLatLon = &lat, &lon, true
		}
	}
	if tr := mapGet(rec, "traits"); tr != nil {
		g.IsAnonProxy = boolOf(mapGet(tr, "is_anonymous_proxy"))
		g.IsSatellite = boolOf(mapGet(tr, "is_satellite_provider"))
	}
	return g
}

var langPreference = []string{"en"}

// ============================================================
//  Rendering
// ============================================================

func printGeo(g GeoResult, a *asnInfo) {
	rows := [][]string{}
	add := func(k, v string) {
		if strings.TrimSpace(v) != "" {
			rows = append(rows, []string{k, v})
		}
	}
	cc := g.CountryISO
	if cc == "" {
		cc = g.RegisteredISO
	}
	countryLine := g.Country
	if countryLine == "" && g.RegisteredCountry != "" {
		countryLine = g.RegisteredCountry + " (registered)"
	}
	if cc != "" {
		countryLine = countryLine + "  [" + cc + "]"
		if g.InEU {
			countryLine += " EU"
		}
	}
	if g.Continent != "" || g.ContinentCode != "" {
		cont := g.Continent
		if g.ContinentCode != "" {
			cont = strings.TrimSpace(cont + " (" + g.ContinentCode + ")")
		}
		add("Continent", cont)
	}
	add("Country", countryLine)
	if len(g.Subdivisions) > 0 {
		add("Region", strings.Join(g.Subdivisions, " / "))
	}
	add("City", g.City)
	add("Postal", g.Postal)
	if g.HasLatLon {
		add("Coordinates", fmt.Sprintf("%.4f, %.4f", *g.Latitude, *g.Longitude))
		if g.AccuracyRadiusKm > 0 {
			add("Accuracy", fmt.Sprintf("~%d km radius", g.AccuracyRadiusKm))
		}
		add("Map", fmt.Sprintf("https://www.openstreetmap.org/?mlat=%.4f&mlon=%.4f#map=10/%.4f/%.4f",
			*g.Latitude, *g.Longitude, *g.Latitude, *g.Longitude))
	}
	add("Time zone", g.TimeZone)
	if g.IsAnonProxy {
		add("Flag", "anonymous proxy")
	}
	if g.IsSatellite {
		add("Flag", "satellite provider")
	}
	if a != nil {
		if a.ASN != "" {
			name := a.Name
			if name != "" {
				add("ASN", "AS"+a.ASN+"  "+name)
			} else {
				add("ASN", "AS"+a.ASN)
			}
		}
		if a.offline {
			add("Network", a.Prefix)
		} else {
			add("BGP prefix", a.Prefix)
		}
		add("Registry", strings.TrimSpace(a.Registry+" "+a.AllocAt))
	}
	if len(rows) == 0 {
		warnMsg("No geolocation data for this address in the database.")
		return
	}
	table([]string{"Field", "Value"}, rows)
}

// ============================================================
//  Actions (shared by TUI + CLI)
// ============================================================

func resolveToIP(input string) (net.IP, string, error) {
	input = strings.TrimSpace(input)
	if ip := net.ParseIP(input); ip != nil {
		return ip, "", nil
	}
	ips, err := net.LookupIP(input)
	if err != nil {
		return nil, "", fmt.Errorf("cannot resolve %q: %w", input, err)
	}
	if len(ips) == 0 {
		return nil, "", fmt.Errorf("cannot resolve %q", input)
	}
	// prefer IPv4
	for _, ip := range ips {
		if ip.To4() != nil {
			return ip, input, nil
		}
	}
	return ips[0], input, nil
}

func geolocate(db *mmReader, ip net.IP) (GeoResult, error) {
	rec, prefix, err := db.Lookup(ip)
	if err != nil {
		return GeoResult{}, err
	}
	g := extractGeo(rec, prefix, langPreference)
	g.IP = ip.String()
	return g, nil
}
