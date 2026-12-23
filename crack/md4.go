package crack

import (
	"encoding/binary"
	"math/bits"
)

// md4Sum is MD4 as described in RFC 1320. NTLM is built on it and the standard
// library does not ship it.
func md4Sum(data []byte) (out [16]byte) {
	s := [4]uint32{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476}
	n := len(data)
	for len(data) >= 64 {
		md4Block(&s, data[:64])
		data = data[64:]
	}
	// Padding: 0x80, zeros, then the length in bits, in one or two blocks.
	var tail [128]byte
	copy(tail[:], data)
	tail[len(data)] = 0x80
	end := 64
	if len(data) >= 56 {
		end = 128
	}
	binary.LittleEndian.PutUint64(tail[end-8:], uint64(n)*8)
	for i := 0; i < end; i += 64 {
		md4Block(&s, tail[i:i+64])
	}
	for i, v := range s {
		binary.LittleEndian.PutUint32(out[i*4:], v)
	}
	return out
}

func md4Block(s *[4]uint32, p []byte) {
	var x [16]uint32
	for i := range x {
		x[i] = binary.LittleEndian.Uint32(p[i*4:])
	}
	a, b, c, d := s[0], s[1], s[2], s[3]

	for i := 0; i < 16; i += 4 {
		a = bits.RotateLeft32(a+(b&c|^b&d)+x[i], 3)
		d = bits.RotateLeft32(d+(a&b|^a&c)+x[i+1], 7)
		c = bits.RotateLeft32(c+(d&a|^d&b)+x[i+2], 11)
		b = bits.RotateLeft32(b+(c&d|^c&a)+x[i+3], 19)
	}
	const k2 = 0x5a827999
	for i := 0; i < 4; i++ {
		a = bits.RotateLeft32(a+(b&c|b&d|c&d)+x[i]+k2, 3)
		d = bits.RotateLeft32(d+(a&b|a&c|b&c)+x[i+4]+k2, 5)
		c = bits.RotateLeft32(c+(d&a|d&b|a&b)+x[i+8]+k2, 9)
		b = bits.RotateLeft32(b+(c&d|c&a|d&a)+x[i+12]+k2, 13)
	}
	const k3 = 0x6ed9eba1
	for _, i := range [4]int{0, 2, 1, 3} {
		a = bits.RotateLeft32(a+(b^c^d)+x[i]+k3, 3)
		d = bits.RotateLeft32(d+(a^b^c)+x[i+8]+k3, 9)
		c = bits.RotateLeft32(c+(d^a^b)+x[i+4]+k3, 11)
		b = bits.RotateLeft32(b+(c^d^a)+x[i+12]+k3, 15)
	}

	s[0] += a
	s[1] += b
	s[2] += c
	s[3] += d
}
