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

func candidatePaths(name string) []string {
	var c []string
	wd, _ := os.Getwd()
	c = append(c, filepath.Join(wd, name))
	if exe, err := os.Executable(); err == nil {
		c = append(c, filepath.Join(filepath.Dir(exe), name))
	}
	home := ""
	if u, err := user.Current(); err == nil {
		home = u.HomeDir
	}
	if home != "" {
		c = append(c,
			filepath.Join(home, ".local/share/GeoIP", name),
		)
	}
	c = append(c,
		"/usr/share/GeoIP/"+name,
		"/var/lib/GeoIP/"+name,
		"/usr/local/share/GeoIP/"+name,
		"/opt/GeoIP/"+name,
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
	// a path the user has set must work, not be replaced silently by another one
	for _, name := range []string{"OGEOIP_DB", "GEOIP_DB"} {
		if p := os.Getenv(name); p != "" {
			if _, err := os.Stat(p); err != nil {
				return "", fmt.Errorf("$%s: %w", name, err)
			}
			return p, nil
		}
	}
	for _, p := range candidatePaths("GeoLite2-City.mmdb") {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, nil
		}
	}
	return "", errors.New("no GeoLite2-City.mmdb found (set --db or $OGEOIP_DB)")
}
