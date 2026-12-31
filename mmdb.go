package main

import (
	"errors"
	"fmt"
	"net"
	"os"
)

// ============================================================
//  MaxMind DB (MMDB) reader — stdlib only, from scratch.
//  Format: binary search tree (record_size 24/28/32), a 16-byte
//  zero separator, the data section, then a metadata section
//  introduced by the marker \xab\xcd\xef "MaxMind.com".
// ============================================================

var metaMarker = []byte{0xab, 0xcd, 0xef, 'M', 'a', 'x', 'M', 'i', 'n', 'd', '.', 'c', 'o', 'm'}

const dataSeparatorSize = 16

type mmReader struct {
	buf            []byte
	nodeCount      uint
	recordSize     uint
	nodeByteSize   uint
	searchTreeSize uint
	dataStart      uint // searchTreeSize + 16; pointers are relative to this
	ipVersion      int
	databaseType   string
	buildEpoch     uint64
	languages      []string
	description    string
}

func openMMDB(path string) (*mmReader, error) {
	buf, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(buf) < len(metaMarker)+2 {
		return nil, errors.New("file too small to be an MMDB")
	}
	// Find the LAST occurrence of the metadata marker.
	idx := lastIndex(buf, metaMarker)
	if idx < 0 {
		return nil, errors.New("not a MaxMind DB (metadata marker not found)")
	}
	metaStart := uint(idx + len(metaMarker))
	r := &mmReader{buf: buf}
	d := &decoder{buf: buf, ptrBase: metaStart}
	metaV, _, err := d.decode(metaStart)
	if err != nil {
		return nil, fmt.Errorf("metadata decode: %w", err)
	}
	meta, ok := metaV.(map[string]interface{})
	if !ok {
		return nil, errors.New("metadata is not a map")
	}
	r.nodeCount = uint(asUint(meta["node_count"]))
	r.recordSize = uint(asUint(meta["record_size"]))
	r.ipVersion = int(asUint(meta["ip_version"]))
	r.databaseType, _ = meta["database_type"].(string)
	r.buildEpoch = asUint(meta["build_epoch"])
	if desc, ok := meta["description"].(map[string]interface{}); ok {
		if en, ok := desc["en"].(string); ok {
			r.description = en
		}
	}
	if langs, ok := meta["languages"].([]interface{}); ok {
		for _, l := range langs {
			if s, ok := l.(string); ok {
				r.languages = append(r.languages, s)
			}
		}
	}
	if r.recordSize != 24 && r.recordSize != 28 && r.recordSize != 32 {
		return nil, fmt.Errorf("unsupported record size %d", r.recordSize)
	}
	if r.nodeCount == 0 {
		return nil, errors.New("metadata missing node_count")
	}
	if r.nodeCount > uint(len(buf)) {
		return nil, errors.New("corrupt MMDB: more nodes than the file can hold")
	}
	r.nodeByteSize = r.recordSize * 2 / 8
	r.searchTreeSize = r.nodeCount * r.nodeByteSize
	r.dataStart = r.searchTreeSize + dataSeparatorSize
	if r.searchTreeSize > uint(idx) {
		return nil, errors.New("corrupt MMDB: search tree overruns metadata")
	}
	return r, nil
}

func lastIndex(hay, needle []byte) int {
	for i := len(hay) - len(needle); i >= 0; i-- {
		match := true
		for j := range needle {
			if hay[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// readNode returns record `index` (0=left/bit0, 1=right/bit1) of a node.
func (r *mmReader) readNode(node uint, index int) uint {
	base := node * r.nodeByteSize
	b := r.buf
	switch r.recordSize {
	case 24:
		off := base + uint(index)*3
		return uint(b[off])<<16 | uint(b[off+1])<<8 | uint(b[off+2])
	case 28:
		if index == 0 {
			return (uint(b[base+3]>>4) << 24) | uint(b[base])<<16 | uint(b[base+1])<<8 | uint(b[base+2])
		}
		return (uint(b[base+3]&0x0f) << 24) | uint(b[base+4])<<16 | uint(b[base+5])<<8 | uint(b[base+6])
	default: // 32
		off := base + uint(index)*4
		return uint(b[off])<<24 | uint(b[off+1])<<16 | uint(b[off+2])<<8 | uint(b[off+3])
	}
}

// Lookup resolves an IP to its decoded record (or nil if not present).
func (r *mmReader) Lookup(ip net.IP) (interface{}, int, error) {
	var addr []byte
	if v4 := ip.To4(); v4 != nil && r.ipVersion == 4 {
		addr = v4 // the tree of an IPv4-only database has just 32 levels
	} else if r.ipVersion == 4 {
		return nil, 0, errors.New("this database holds IPv4 addresses only")
	} else if v4 != nil {
		// Walk 96 zero bits then the 32 address bits (IPv4-in-IPv6 tree).
		addr = make([]byte, 16)
		copy(addr[12:], v4)
	} else {
		addr = ip.To16()
		if addr == nil {
			return nil, 0, errors.New("invalid IP")
		}
	}
	node := uint(0)
	bitLen := len(addr) * 8
	prefix := 0
	for i := 0; i < bitLen; i++ {
		if node >= r.nodeCount {
			break
		}
		bit := (addr[i>>3] >> (7 - uint(i&7))) & 1
		node = r.readNode(node, int(bit))
		prefix++
	}
	// For IPv4 report the prefix in IPv4 terms (/24, not /120 of the ::/96 tree).
	if ip.To4() != nil && bitLen == 128 {
		prefix = max(0, prefix-96)
	}
	if node == r.nodeCount {
		return nil, prefix, nil // no data
	}
	if node < r.nodeCount {
		return nil, prefix, errors.New("search ended inside the tree")
	}
	// node > nodeCount → data pointer.
	offset := r.searchTreeSize + (node - r.nodeCount)
	if offset < r.dataStart || offset >= uint(len(r.buf)) {
		return nil, prefix, errors.New("data pointer out of range")
	}
	d := &decoder{buf: r.buf, ptrBase: r.dataStart}
	v, _, err := d.decode(offset)
	return v, prefix, err
}
