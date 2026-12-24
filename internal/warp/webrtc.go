package warp

import (
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"math/rand/v2"
	"strings"
)

// A WebRTC mask is an ICE connectivity check: a STUN Binding Request with the
// attributes a calling SDK sends (USERNAME, PRIORITY, ICE-CONTROLLING,
// USE-CANDIDATE) and a valid FINGERPRINT. Its layout copies a check captured
// from a working community config (SOFTWARE "twilio-srtp"), which carried
// video through WARP where a bare 20-byte STUN header did not: a call is
// expected to move a lot of UDP, so the flow looks ordinary.

const (
	stunCookie      = 0x2112a442
	stunFingerprint = 0x5354554e

	attrUsername       = 0x0006
	attrPriority       = 0x0024
	attrUseCandidate   = 0x0025
	attrPadding        = 0x0026
	attrSoftware       = 0x8022
	attrFingerprint    = 0x8028
	attrICEControlling = 0x802a
)

const digits = "0123456789"
const alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func randString(set string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = set[rand.IntN(len(set))]
	}
	return string(b)
}

// iceSession is what stays the same across the checks of one call.
type iceSession struct {
	username string
	tieBreak []byte
	priority uint32
}

func newICESession() iceSession {
	// priority = type preference << 24 | local preference << 8 | (256 - component)
	prio := uint32(100+rand.IntN(27))<<24 | uint32(rand.IntN(1<<16))<<8 | 255
	return iceSession{
		username: randString(digits, 10) + ":" + randString(alnum, 11),
		tieBreak: randBytes(8),
		priority: prio,
	}
}

func stunAttr(b []byte, typ uint16, v []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
	b = append(b, v...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// check builds one ICE Binding Request with a fresh transaction ID.
func (s iceSession) check() []byte {
	b := binary.BigEndian.AppendUint16(nil, 0x0001) // Binding Request
	b = append(b, 0, 0)                             // length, set below
	b = binary.BigEndian.AppendUint32(b, stunCookie)
	b = append(b, randBytes(12)...)
	b = stunAttr(b, attrSoftware, []byte("twilio-srtp"))
	b = stunAttr(b, attrUsername, []byte(s.username))
	b = stunAttr(b, attrPriority, binary.BigEndian.AppendUint32(nil, s.priority))
	b = stunAttr(b, attrICEControlling, s.tieBreak)
	b = stunAttr(b, attrUseCandidate, nil)
	b = stunAttr(b, attrPadding, randBytes(100))
	// FINGERPRINT covers the message with the length already including itself
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)-20+8))
	fp := crc32.ChecksumIEEE(b) ^ stunFingerprint
	return stunAttr(b, attrFingerprint, binary.BigEndian.AppendUint32(nil, fp))
}

// WebRTCSignatures returns n ICE checks of one session as I-packet tags
// (I1, I2, ...): same USERNAME, new transaction ID each, like retransmits.
func WebRTCSignatures(n int) []string {
	s := newICESession()
	out := make([]string, n)
	for i := range out {
		out[i] = "<b 0x" + hex.EncodeToString(s.check()) + ">"
	}
	return out
}

// isICECheck reports whether tag is a single-blob ICE Binding Request with a
// USERNAME and a valid FINGERPRINT.
func isICECheck(tag string) bool {
	tag = strings.TrimSpace(tag)
	if !strings.HasPrefix(tag, "<b 0x") || !strings.HasSuffix(tag, ">") || strings.Count(tag, "<") != 1 {
		return false
	}
	b, err := hex.DecodeString(tag[5 : len(tag)-1])
	if err != nil || len(b) < 28 || binary.BigEndian.Uint16(b) != 0x0001 ||
		binary.BigEndian.Uint32(b[4:]) != stunCookie || int(binary.BigEndian.Uint16(b[2:]))+20 != len(b) {
		return false
	}
	user, fpOK := false, false
	for i := 20; i+4 <= len(b); {
		typ, l := binary.BigEndian.Uint16(b[i:]), int(binary.BigEndian.Uint16(b[i+2:]))
		if i+4+l > len(b) {
			return false
		}
		switch typ {
		case attrUsername:
			user = l > 0
		case attrFingerprint:
			fpOK = l == 4 && i+8 == len(b) &&
				crc32.ChecksumIEEE(b[:i])^stunFingerprint == binary.BigEndian.Uint32(b[i+4:])
		}
		i += 4 + l + (-l & 3)
	}
	return user && fpOK
}

// Mask modes of a WARP tunnel: which I1 disguise scans and healing may use.
const (
	MaskAuto   = ""       // as the profile generates it
	MaskQUIC   = "quic"   // real QUIC Initial with a real site's SNI
	MaskWebRTC = "webrtc" // ICE connectivity check of a WebRTC call
)

// ValidMaskMode reports whether m is a known mask mode.
func ValidMaskMode(m string) bool { return m == MaskAuto || m == MaskQUIC || m == MaskWebRTC }

// MaskKind tells which generated disguise an I-packet tag is.
func MaskKind(tag string) string {
	switch {
	case MaskSNI(tag) != "":
		return MaskQUIC
	case isICECheck(tag):
		return MaskWebRTC
	}
	return ""
}

// MaskLabel is a short human label of an I1 disguise: the SNI of a QUIC mask,
// "WebRTC" for an ICE check, "" otherwise.
func MaskLabel(tag string) string {
	if sni := MaskSNI(tag); sni != "" {
		return sni
	}
	if isICECheck(tag) {
		return "WebRTC"
	}
	return ""
}

// ApplyMaskMode returns a copy of params with I1 (and, for WebRTC, I2) set to
// a fresh disguise of the given mode. MaskAuto returns params as is.
func ApplyMaskMode(params map[string]string, mode string) map[string]string {
	if mode == MaskAuto {
		return params
	}
	out := make(map[string]string, len(params)+2)
	for k, v := range params {
		out[k] = v
	}
	switch mode {
	case MaskQUIC:
		out["i1"] = RandomQUICSignature()
		if MaskKind(out["i2"]) == MaskWebRTC {
			delete(out, "i2")
		}
	case MaskWebRTC:
		s := WebRTCSignatures(2)
		out["i1"], out["i2"] = s[0], s[1]
	}
	return out
}
