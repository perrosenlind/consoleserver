package pcapconv

import "encoding/binary"

// Ethertypes used by link detection and conversion.
const (
	etherIPv4  = 0x0800
	etherARP   = 0x0806
	etherVLAN  = 0x8100
	etherQinQ  = 0x88a8
	etherIPv6  = 0x86dd
	etherPPPoE = 0x8864
	etherLLDP  = 0x88cc
	etherMPLS  = 0x8847
)

// Synthesized Ethernet addresses (locally administered, documented in the
// package comment). Inbound packets go synthMAC1 -> synthMAC2, outbound the
// reverse.
var (
	synthMAC1 = [6]byte{0x02, 0, 0, 0, 0, 0x01}
	synthMAC2 = [6]byte{0x02, 0, 0, 0, 0, 0x02}
)

// Linux SLL packet types and ARPHRD values.
const (
	sllHost     = 0
	sllOutgoing = 4
	arphrdEther = 1
	arphrdNone  = 0xfffe
)

// ipv4HeaderValid reports whether b starts with a plausible IPv4 header with
// a correct header checksum.
func ipv4HeaderValid(b []byte) bool {
	if len(b) < 20 || b[0]>>4 != 4 {
		return false
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl {
		return false
	}
	if tl := int(binary.BigEndian.Uint16(b[2:4])); tl != 0 && tl < ihl {
		return false
	}
	return Checksum(b[:ihl]) == 0
}

// ipv6HeaderPlausible reports whether b starts with an IPv6 header.
func ipv6HeaderPlausible(b []byte) bool {
	if len(b) < 40 || b[0]>>4 != 6 {
		return false
	}
	switch b[6] { // next header
	case 0, 6, 17, 43, 44, 50, 51, 58, 59, 60, 132, 135:
		return true
	}
	return false
}

// Checksum returns the Internet checksum (RFC 1071) of b. Over a header that
// contains a valid checksum it returns 0.
func Checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// knownEthertype reports whether t is an ethertype we accept as evidence of
// an Ethernet header.
func knownEthertype(t uint16) bool {
	switch t {
	case etherIPv4, etherARP, etherVLAN, etherQinQ, etherIPv6, etherPPPoE, 0x8863, etherLLDP, etherMPLS, 0x88e5, 0x8809, 0x888e:
		return true
	}
	return false
}

// l2Payload returns the ethertype and payload offset of an Ethernet frame,
// skipping up to two VLAN tags. ok is false if the frame is too short.
func l2Payload(b []byte) (etype uint16, off int, ok bool) {
	if len(b) < 14 {
		return 0, 0, false
	}
	etype, off = binary.BigEndian.Uint16(b[12:14]), 14
	for i := 0; i < 2 && (etype == etherVLAN || etype == etherQinQ); i++ {
		if len(b) < off+4 {
			return 0, 0, false
		}
		etype, off = binary.BigEndian.Uint16(b[off+2:off+4]), off+4
	}
	return etype, off, true
}

// Classify decides whether b starts at an IP header (LinkTypeRaw), an
// Ethernet header (LinkTypeEthernet) or a Linux cooked header
// (LinkTypeLinuxSLL). Strong evidence (valid IPv4 checksum, ethertype with a
// consistent inner header) wins over the first nibble.
func Classify(b []byte) LinkType {
	if ipv4HeaderValid(b) {
		return LinkTypeRaw
	}
	if et, off, ok := l2Payload(b); ok && knownEthertype(et) {
		inner := b[off:]
		switch {
		case et == etherIPv4 && len(inner) >= 20 && inner[0]>>4 == 4,
			et == etherIPv6 && len(inner) >= 1 && inner[0]>>4 == 6,
			et != etherIPv4 && et != etherIPv6:
			return LinkTypeEthernet
		}
	}
	if len(b) >= 16 && b[0] == 0 && b[1] <= 4 && binary.BigEndian.Uint16(b[2:4]) == arphrdEther &&
		binary.BigEndian.Uint16(b[4:6]) == 6 && knownEthertype(binary.BigEndian.Uint16(b[14:16])) {
		return LinkTypeLinuxSLL
	}
	if ipv6HeaderPlausible(b) || (len(b) > 0 && (b[0]>>4 == 4 || b[0]>>4 == 6)) {
		return LinkTypeRaw
	}
	return LinkTypeEthernet
}

// ExpectedLen returns the packet length implied by the headers in b
// (IPv4 total length, IPv6 payload length + 40, ARP size), or -1 if it
// cannot be determined from the bytes available.
func ExpectedLen(b []byte, lt LinkType) int {
	off := 0
	var etype uint16
	switch lt {
	case LinkTypeEthernet:
		var ok bool
		if etype, off, ok = l2Payload(b); !ok {
			return -1
		}
	case LinkTypeLinuxSLL:
		if len(b) < 16 {
			return -1
		}
		etype, off = binary.BigEndian.Uint16(b[14:16]), 16
	case LinkTypeRaw:
		if len(b) == 0 {
			return -1
		}
		switch b[0] >> 4 {
		case 4:
			etype = etherIPv4
		case 6:
			etype = etherIPv6
		default:
			return -1
		}
	default:
		return -1
	}
	p := b[off:]
	switch etype {
	case etherIPv4:
		if len(p) < 4 {
			return -1
		}
		tl := int(binary.BigEndian.Uint16(p[2:4]))
		if tl == 0 { // TSO/GSO: unknown
			return -1
		}
		return off + tl
	case etherIPv6:
		if len(p) < 6 {
			return -1
		}
		pl := int(binary.BigEndian.Uint16(p[4:6]))
		if pl == 0 { // jumbogram
			return -1
		}
		return off + 40 + pl
	case etherARP:
		if len(p) < 6 {
			return -1
		}
		return off + 8 + 2*int(p[4]) + 2*int(p[5])
	}
	return -1
}

// minFrame is the minimum Ethernet frame size without FCS; frames shorter
// than their headers say are truncated, longer ones up to this are padded.
const minFrame = 60

// ConvertLink converts p.Data from p.LinkType to lt and returns the new data
// (appended to buf[:0]). ok is false when the packet cannot be represented
// (e.g. ARP as RAW).
func ConvertLink(buf []byte, p *Packet, lt LinkType) (out []byte, ok bool) {
	d := p.Data
	if p.LinkType == lt {
		return append(buf[:0], d...), true
	}
	switch p.LinkType {
	case LinkTypeRaw:
		var et uint16
		switch {
		case len(d) > 0 && d[0]>>4 == 4:
			et = etherIPv4
		case len(d) > 0 && d[0]>>4 == 6:
			et = etherIPv6
		default:
			return nil, false
		}
		switch lt {
		case LinkTypeEthernet:
			src, dst := synthMAC1, synthMAC2
			if p.Direction == DirOut {
				src, dst = dst, src
			}
			out = append(buf[:0], dst[:]...)
			out = append(out, src[:]...)
			out = binary.BigEndian.AppendUint16(out, et)
			return append(out, d...), true
		case LinkTypeLinuxSLL:
			out = sllHeader(buf[:0], p.Direction, arphrdNone, nil, et)
			return append(out, d...), true
		}
	case LinkTypeEthernet:
		if len(d) < 14 {
			return nil, false
		}
		switch lt {
		case LinkTypeRaw:
			et, off, ok := l2Payload(d)
			if !ok || (et != etherIPv4 && et != etherIPv6) {
				return nil, false
			}
			return append(buf[:0], d[off:]...), true
		case LinkTypeLinuxSLL:
			out = sllHeader(buf[:0], p.Direction, arphrdEther, d[6:12], binary.BigEndian.Uint16(d[12:14]))
			return append(out, d[14:]...), true
		}
	case LinkTypeLinuxSLL:
		if len(d) < 16 {
			return nil, false
		}
		et := binary.BigEndian.Uint16(d[14:16])
		switch lt {
		case LinkTypeRaw:
			if et != etherIPv4 && et != etherIPv6 {
				return nil, false
			}
			return append(buf[:0], d[16:]...), true
		case LinkTypeEthernet:
			src := synthMAC1
			if binary.BigEndian.Uint16(d[4:6]) == 6 {
				copy(src[:], d[6:12])
			}
			dst := synthMAC2
			out = append(buf[:0], dst[:]...)
			out = append(out, src[:]...)
			out = binary.BigEndian.AppendUint16(out, et)
			return append(out, d[16:]...), true
		}
	}
	return nil, false
}

func sllHeader(b []byte, dir Direction, hatype uint16, addr []byte, proto uint16) []byte {
	pt := uint16(sllHost)
	if dir == DirOut {
		pt = sllOutgoing
	}
	b = binary.BigEndian.AppendUint16(b, pt)
	b = binary.BigEndian.AppendUint16(b, hatype)
	b = binary.BigEndian.AppendUint16(b, uint16(len(addr)))
	var a [8]byte
	copy(a[:], addr)
	b = append(b, a[:]...)
	return binary.BigEndian.AppendUint16(b, proto)
}
