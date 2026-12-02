package main

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
)

// ============================================================
//  DB discovery
// ============================================================

func candidatePaths() []string {
	var c []string
	if p := os.Getenv("OGEOIP_DB"); p != "" {
		c = append(c, p)
	}
	if p := os.Getenv("GEOIP_DB"); p != "" {
		c = append(c, p)
	}
	wd, _ := os.Getwd()
	c = append(c, filepath.Join(wd, "GeoLite2-City.mmdb"))
	if exe, err := os.Executable(); err == nil {
		c = append(c, filepath.Join(filepath.Dir(exe), "GeoLite2-City.mmdb"))
	}
	home := ""
	if u, err := user.Current(); err == nil {
		home = u.HomeDir
	}
	if home != "" {
		c = append(c,
			filepath.Join(home, ".local/share/GeoIP/GeoLite2-City.mmdb"),
			filepath.Join(home, "Desktop/hik/geoip/GeoLite2-City.mmdb"),
		)
	}
	c = append(c,
		"/usr/share/GeoIP/GeoLite2-City.mmdb",
		"/var/lib/GeoIP/GeoLite2-City.mmdb",
		"/usr/local/share/GeoIP/GeoLite2-City.mmdb",
		"/opt/GeoIP/GeoLite2-City.mmdb",
	)
	return c
}

func findDB(explicit string) (string, error) {
	if explicit != "" {
		if _, err := os.Stat(explicit); err != nil {
			return "", fmt.Errorf("--db %q: %w", explicit, err)
		}
		return explicit, nil
	}
	for _, p := range candidatePaths() {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, nil
		}
	}
	return "", errors.New("no GeoLite2-City.mmdb found (set --db or $OGEOIP_DB)")
}
