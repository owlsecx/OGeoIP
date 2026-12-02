package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// ---- data-section decoder ----

type decoder struct {
	buf     []byte
	ptrBase uint // offset that data pointers are relative to
	depth   int
}

func (d *decoder) decode(off uint) (interface{}, uint, error) {
	if off >= uint(len(d.buf)) {
		return nil, off, errors.New("offset past end of buffer")
	}
	if d.depth > 512 {
		return nil, off, errors.New("decode recursion too deep")
	}
	ctrl := d.buf[off]
	off++
	typ := ctrl >> 5
	if typ == 0 { // extended type
		if off >= uint(len(d.buf)) {
			return nil, off, errors.New("truncated extended type")
		}
		typ = d.buf[off] + 7
		off++
	}
	if typ == 1 { // pointer
		return d.decodePointer(ctrl, off)
	}
	size := uint(ctrl & 0x1f)
	switch {
	case size == 29:
		size = 29 + uint(d.buf[off])
		off++
	case size == 30:
		size = 285 + uint(d.buf[off])<<8 | uint(d.buf[off+1])
		off += 2
	case size == 31:
		size = 65821 + uint(d.buf[off])<<16 | uint(d.buf[off+1])<<8 | uint(d.buf[off+2])
		off += 3
	}
	switch typ {
	case 2: // UTF-8 string
		end := off + size
		if end > uint(len(d.buf)) {
			return nil, off, errors.New("string overruns buffer")
		}
		return string(d.buf[off:end]), end, nil
	case 3: // double
		if off+8 > uint(len(d.buf)) {
			return nil, off, errors.New("double overruns buffer")
		}
		bits := binary.BigEndian.Uint64(d.buf[off : off+8])
		return math.Float64frombits(bits), off + 8, nil
	case 4: // bytes
		end := off + size
		if end > uint(len(d.buf)) {
			return nil, off, errors.New("bytes overrun buffer")
		}
		b := make([]byte, size)
		copy(b, d.buf[off:end])
		return b, end, nil
	case 5, 6, 9, 10: // uint16/32/64/128
		return d.readUint(off, size)
	case 7: // map
		return d.decodeMap(off, size)
	case 8: // int32
		return d.readInt(off, size)
	case 11: // array
		return d.decodeArray(off, size)
	case 14: // boolean
		return size != 0, off, nil
	case 15: // float (float32)
		if off+4 > uint(len(d.buf)) {
			return nil, off, errors.New("float overruns buffer")
		}
		bits := binary.BigEndian.Uint32(d.buf[off : off+4])
		return float64(math.Float32frombits(bits)), off + 4, nil
	default:
		return nil, off, fmt.Errorf("unknown MMDB data type %d", typ)
	}
}

func (d *decoder) decodePointer(ctrl byte, off uint) (interface{}, uint, error) {
	pSize := (ctrl >> 3) & 0x3
	var ptr uint
	switch pSize {
	case 0:
		ptr = (uint(ctrl&0x7) << 8) | uint(d.buf[off])
		off++
	case 1:
		ptr = (uint(ctrl&0x7)<<16 | uint(d.buf[off])<<8 | uint(d.buf[off+1])) + 2048
		off += 2
	case 2:
		ptr = (uint(ctrl&0x7)<<24 | uint(d.buf[off])<<16 | uint(d.buf[off+1])<<8 | uint(d.buf[off+2])) + 526336
		off += 3
	default: // 3
		ptr = uint(d.buf[off])<<24 | uint(d.buf[off+1])<<16 | uint(d.buf[off+2])<<8 | uint(d.buf[off+3])
		off += 4
	}
	target := d.ptrBase + ptr
	sub := &decoder{buf: d.buf, ptrBase: d.ptrBase, depth: d.depth + 1}
	v, _, err := sub.decode(target)
	return v, off, err // main stream advances past the pointer only
}

func (d *decoder) readUint(off, size uint) (interface{}, uint, error) {
	end := off + size
	if end > uint(len(d.buf)) {
		return nil, off, errors.New("uint overruns buffer")
	}
	var v uint64
	for _, b := range d.buf[off:end] {
		v = v<<8 | uint64(b)
	}
	return v, end, nil
}

func (d *decoder) readInt(off, size uint) (interface{}, uint, error) {
	end := off + size
	if end > uint(len(d.buf)) {
		return nil, off, errors.New("int overruns buffer")
	}
	var v int64
	for _, b := range d.buf[off:end] {
		v = v<<8 | int64(b)
	}
	return v, end, nil
}

func (d *decoder) decodeMap(off, size uint) (interface{}, uint, error) {
	m := make(map[string]interface{}, size)
	for i := uint(0); i < size; i++ {
		kv, noff, err := d.decode(off)
		if err != nil {
			return nil, noff, err
		}
		key, ok := kv.(string)
		if !ok {
			return nil, noff, errors.New("map key is not a string")
		}
		val, noff2, err := d.decode(noff)
		if err != nil {
			return nil, noff2, err
		}
		m[key] = val
		off = noff2
	}
	return m, off, nil
}

func (d *decoder) decodeArray(off, size uint) (interface{}, uint, error) {
	arr := make([]interface{}, 0, size)
	for i := uint(0); i < size; i++ {
		v, noff, err := d.decode(off)
		if err != nil {
			return nil, noff, err
		}
		arr = append(arr, v)
		off = noff
	}
	return arr, off, nil
}

func asUint(v interface{}) uint64 {
	switch n := v.(type) {
	case uint64:
		return n
	case int64:
		if n < 0 {
			return 0
		}
		return uint64(n)
	}
	return 0
}
