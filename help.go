package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"OGeoIP finds where an IP address is located (country, region, city, coordinates, time zone, accuracy radius) using a local MaxMind GeoLite2-City .mmdb database. Lookups are offline, so there are no API keys, no rate limits, and the IP you investigate is not sent to anyone unless you ask for a DNS or ASN lookup.",
	"It also classifies IPs (private, loopback, CGNAT, documentation, multicast, reserved ...), does reverse / forward DNS, and finds the ASN, owner and BGP prefix through the Team Cymru DNS service. These DNS features need network access.",
}

var owlHelpFlow = []string{
	"Type the number of an option and press Enter. The database is found automatically in this order: --db, $OGEOIP_DB, ./GeoLite2-City.mmdb, next to the binary, ~/.local/share/GeoIP, /usr/share/GeoIP. If it is missing, download GeoLite2-City.mmdb (free MaxMind account) and put it in one of those places. [H] opens this help, [0] or a blank line quits.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "Geolocate IP: enter an IP (8.8.8.8, 2001:4860::8888) or a hostname, which is resolved first. Shows location, coordinates and time zone, and the ASN: from GeoLite2-ASN.mmdb when it is there, otherwise it asks before going online. Private / reserved addresses are explained instead, because they have no public location."},
	{"2", "Classify IP: enter an IP to see its scope and which reserved range (RFC) it belongs to. Works without the database."},
	{"3", "Reverse DNS: enter an IP to get its PTR host names."},
	{"4", "Forward DNS: enter a hostname to get its A / AAAA addresses."},
	{"5", "ASN lookup: enter an IP to get the AS number, owner, BGP prefix and registry."},
	{"6", "Bulk geolocate: paste IPs separated by commas, spaces or new lines, and finish with an empty line. Prints one table row per IP. There is no limit, because everything is offline."},
	{"7", "Database info: version, build date, IP version and record count of the loaded .mmdb."},
	{"8", "Log file: give any text or .gz log (web server, SSH, firewall, mail). Every IP address in it is counted and located; you get the top countries, networks and addresses, and can save an HTML, CSV or JSON report."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "IP geolocation is approximate. City-level results can be tens of kilometres off. Check the accuracy radius."},
	{"*", "VPNs, proxies, Tor and cloud providers show the server's location, not the person's."},
	{"*", "Put the free GeoLite2-ASN.mmdb next to GeoLite2-City.mmdb to see the network (AS number and organisation) of every address without going online."},
	{"*", "MaxMind updates GeoLite2 twice a week. Refresh the .mmdb regularly for accurate results."},
}

func owlHelpCLI() { usage() }
