package main

import (
	"bufio"
	"cmp"
	"compress/gzip"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
)

// ============================================================
//  Reading addresses out of log files
// ============================================================

// addrHits is one address and the number of lines it appears in.
type addrHits struct {
	IP   string
	Hits int
}

type logScan struct {
	Files     []string
	Lines     int
	WithAddrs int
	Found     []addrHits // most frequent first
}

func isWordByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c >= 0x80
}

func isAddrByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == ':' || c == '.'
}

// addressesIn finds the IPv4 and IPv6 addresses in one line of any text.
// Version numbers (Chrome/120.0.0.0, linux-6.1.0.13) and host names that
// contain an address are not taken for addresses.
func addressesIn(line string) []netip.Addr {
	var out []netip.Addr
	add := func(s string) bool {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return false
		}
		if a = a.Unmap(); !a.IsUnspecified() && !slices.Contains(out, a) {
			out = append(out, a)
		}
		return true
	}
	at := func(i int) byte {
		if i < 0 || i >= len(line) {
			return ' '
		}
		return line[i]
	}
	for i := 0; i < len(line); {
		if !isAddrByte(line[i]) {
			i++
			continue
		}
		start := i
		for i < len(line) && isAddrByte(line[i]) {
			i++
		}
		tok := line[start:i]
		if strings.Count(tok, ":") >= 2 && !isWordByte(at(i)) {
			v6 := strings.TrimSuffix(tok, ".")
			if isWordByte(at(start - 1)) { // "outside:2001:db8::1"
				_, v6, _ = strings.Cut(v6, ":")
			}
			if strings.HasSuffix(v6, ":") && !strings.HasSuffix(v6, "::") {
				v6 = v6[:len(v6)-1]
			}
			// Apache writes address and port of a client without brackets
			if strings.HasSuffix(line[:start], "[client ") && strings.Contains(line[:start], "[pid ") {
				v6 = v6[:max(0, strings.LastIndexByte(v6, ':'))]
			}
			if strings.Contains(v6, ":") && add(v6) {
				continue
			}
		}
		pos := start
		for _, part := range strings.Split(tok, ":") {
			from, to := pos, pos+len(part)
			pos = to + 1
			if strings.Count(part, ".") < 3 {
				continue
			}
			before, after := at(from-1), at(to)
			if isWordByte(before) || before == '-' || isWordByte(after) || after == '-' && isWordByte(at(to+1)) {
				continue
			}
			// "//1.2.3.4" is a URL, "outside/1.2.3.4(80)" a firewall log, "Name/1.2.3.4" a version
			if before == '/' && at(from-2) != '/' && after != '(' {
				continue
			}
			add(strings.TrimSuffix(part, "."))
		}
	}
	return out
}

// scanLogs counts the addresses in text files, .gz files and "-" (stdin).
func scanLogs(paths []string) (*logScan, error) {
	scan := &logScan{Files: paths}
	hits := map[netip.Addr]int{}
	for _, p := range paths {
		if err := scanLog(p, scan, hits); err != nil {
			return nil, err
		}
	}
	addrs := make([]netip.Addr, 0, len(hits))
	for a := range hits {
		addrs = append(addrs, a)
	}
	slices.SortFunc(addrs, func(a, b netip.Addr) int {
		return cmp.Or(cmp.Compare(hits[b], hits[a]), a.Compare(b))
	})
	for _, a := range addrs {
		scan.Found = append(scan.Found, addrHits{a.String(), hits[a]})
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no IP address found in %s", strings.Join(paths, ", "))
	}
	return scan, nil
}

func scanLog(path string, scan *logScan, hits map[netip.Addr]int) error {
	var in io.Reader = stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	br := bufio.NewReaderSize(in, 1<<16)
	if magic, _ := br.Peek(2); string(magic) == "\x1f\x8b" {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		br = bufio.NewReaderSize(gz, 1<<16)
	}
	for {
		line, err := br.ReadString('\n')
		if line != "" {
			scan.Lines++
			found := addressesIn(line)
			for _, a := range found {
				hits[a]++
			}
			if len(found) > 0 {
				scan.WithAddrs++
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
}
