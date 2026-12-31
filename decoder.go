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
	if size >= 29 { // the real size follows in 1-3 bytes
		n := size - 28
		v, err := d.bigEndian(off, n)
		if err != nil {
			return nil, off, err
		}
		size = [...]uint{29, 285, 65821}[n-1] + v
		off += n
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

// bigEndian reads an n-byte number, checking the end of the buffer.
func (d *decoder) bigEndian(off, n uint) (uint, error) {
	if off+n > uint(len(d.buf)) {
		return 0, errors.New("database ends unexpectedly")
	}
	var v uint
	for _, b := range d.buf[off : off+n] {
		v = v<<8 | uint(b)
	}
	return v, nil
}

func (d *decoder) decodePointer(ctrl byte, off uint) (interface{}, uint, error) {
	pSize := (ctrl >> 3) & 0x3
	n := uint(pSize) + 1
	v, err := d.bigEndian(off, n)
	if err != nil {
		return nil, off, err
	}
	off += n
	var ptr uint
	switch pSize {
	case 0:
		ptr = uint(ctrl&0x7)<<8 + v
	case 1:
		ptr = uint(ctrl&0x7)<<16 + v + 2048
	case 2:
		ptr = uint(ctrl&0x7)<<24 + v + 526336
	default: // 3
		ptr = v
	}
	target := d.ptrBase + ptr
	sub := &decoder{buf: d.buf, ptrBase: d.ptrBase, depth: d.depth + 1}
	val, _, err := sub.decode(target)
	return val, off, err // main stream advances past the pointer only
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
	if size == 4 {
		v = int64(int32(v)) // only a full 4-byte value can be negative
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
