package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// ============================================================
//  ASN / BGP prefix via Team Cymru DNS (origin.asn.cymru.com)
// ============================================================

type asnInfo struct {
	ASN      string
	Prefix   string
	Country  string
	Registry string
	AllocAt  string
	Name     string
	offline  bool // from the ASN database, not from BGP
}

func reverseV4(ip net.IP) string {
	v4 := ip.To4()
	if v4 == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d", v4[3], v4[2], v4[1], v4[0])
}

func reverseV6(ip net.IP) string {
	v6 := ip.To16()
	if v6 == nil || ip.To4() != nil {
		return ""
	}
	var b strings.Builder
	for i := len(v6) - 1; i >= 0; i-- {
		b.WriteString(fmt.Sprintf("%x.%x.", v6[i]&0x0f, v6[i]>>4))
	}
	return strings.TrimSuffix(b.String(), ".")
}

var asnResolveTimeout = 5 * time.Second

func contextTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

var errNoASN = errors.New("No ASN record: the address is not announced in BGP")

// isNotFound: the DNS answered that there is no such record (not a failure).
func isNotFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

func lookupASN(ip net.IP) (*asnInfo, error) {
	var query string
	if ip.To4() != nil {
		rev := reverseV4(ip)
		if rev == "" {
			return nil, errors.New("bad IPv4")
		}
		query = rev + ".origin.asn.cymru.com."
	} else {
		rev := reverseV6(ip)
		if rev == "" {
			return nil, errors.New("bad IPv6")
		}
		query = rev + ".origin6.asn.cymru.com."
	}
	res := net.Resolver{}
	ctx, cancel := contextTimeout(asnResolveTimeout)
	defer cancel()
	txts, err := res.LookupTXT(ctx, query)
	if isNotFound(err) {
		return nil, errNoASN
	}
	if err != nil {
		return nil, err
	}
	if len(txts) == 0 {
		return nil, errNoASN
	}
	// "15169 | 8.8.8.0/24 | US | arin | 2023-12-28"
	// If several ASNs map a prefix, pick the most specific prefix.
	best := txts[0]
	bestLen := -1
	for _, t := range txts {
		parts := strings.Split(t, "|")
		if len(parts) >= 2 {
			if _, cidr, err := net.ParseCIDR(strings.TrimSpace(parts[1])); err == nil {
				ones, _ := cidr.Mask.Size()
				if ones > bestLen {
					bestLen = ones
					best = t
				}
			}
		}
	}
	a := parseCymru(best)
	// AS name: AS<n>.asn.cymru.com
	if a.ASN != "" {
		firstAS := strings.Fields(a.ASN)[0]
		ctx2, cancel2 := contextTimeout(asnResolveTimeout)
		defer cancel2()
		if n, err := res.LookupTXT(ctx2, "AS"+firstAS+".asn.cymru.com."); err == nil && len(n) > 0 {
			np := strings.Split(n[0], "|")
			if len(np) >= 5 {
				a.Name = strings.TrimSpace(np[4])
			}
		}
	}
	return a, nil
}

func parseCymru(t string) *asnInfo {
	p := strings.Split(t, "|")
	for i := range p {
		p[i] = strings.TrimSpace(p[i])
	}
	a := &asnInfo{}
	if len(p) > 0 {
		a.ASN = p[0]
	}
	if len(p) > 1 {
		a.Prefix = p[1]
	}
	if len(p) > 2 {
		a.Country = p[2]
	}
	if len(p) > 3 {
		a.Registry = p[3]
	}
	if len(p) > 4 {
		a.AllocAt = p[4]
	}
	return a
}
