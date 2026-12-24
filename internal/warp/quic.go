package warp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	mrand "math/rand/v2"
	"strings"
)

// A real QUIC v1 client Initial carrying a TLS 1.3 ClientHello for a chosen
// SNI. DPI can decrypt Initial packets (the keys derive from the packet's own
// DCID), so a correctly encrypted packet reads as an ordinary HTTP/3 visit to
// that site, while a QUIC header followed by random bytes does not decrypt and
// looks anomalous.

var quicV1Salt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}

// QUICInitial builds a padded, encrypted QUIC v1 client Initial for sni.
func QUICInitial(sni string) ([]byte, error) {
	sni = strings.TrimSpace(strings.ToLower(sni))
	if sni == "" || len(sni) > 253 {
		return nil, errors.New("пустой или слишком длинный домен")
	}
	dcid := randBytes(8)
	pnLen := 1
	total := 1200 + mrand.IntN(51) // Chromium pads to 1250, others to 1200

	hello := clientHello(sni)
	frame := []byte{0x06}
	frame = appendVarint(frame, 0)
	frame = appendVarint(frame, uint64(len(hello)))
	frame = append(frame, hello...)

	// header: flags, version, dcid, scid(0), token(0), length(2-byte varint), pn
	hdrLen := 1 + 4 + 1 + len(dcid) + 1 + 1 + 2
	plainLen := total - hdrLen - pnLen - 16
	if plainLen < len(frame) {
		plainLen = len(frame)
	}
	plain := make([]byte, plainLen) // trailing zeros are PADDING frames
	copy(plain, frame)

	hdr := []byte{0xc0 | byte(pnLen-1), 0, 0, 0, 1, byte(len(dcid))}
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0, 0) // scid len 0, token len 0
	length := pnLen + plainLen + 16
	hdr = append(hdr, 0x40|byte(length>>8), byte(length))
	pnOff := len(hdr)
	hdr = append(hdr, 0) // packet number 0

	key, iv, hp, err := initialKeys(dcid)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := append([]byte(nil), iv...) // pn 0: nonce == iv
	pkt := aead.Seal(append([]byte(nil), hdr...), nonce, plain, hdr)

	hpb, err := aes.NewCipher(hp)
	if err != nil {
		return nil, err
	}
	mask := make([]byte, 16)
	hpb.Encrypt(mask, pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		pkt[pnOff+i] ^= mask[1+i]
	}
	return pkt, nil
}

// QUICSignature returns an AmneziaWG I-packet tag (<b 0x...>) with a QUIC
// Initial for sni.
func QUICSignature(sni string) (string, error) {
	p, err := QUICInitial(sni)
	if err != nil {
		return "", err
	}
	return "<b 0x" + hex.EncodeToString(p) + ">", nil
}

// MaskSNI decrypts an I-packet tag holding a single QUIC v1 Initial and
// returns the SNI inside its ClientHello, or "" if it is not one.
func MaskSNI(tag string) string {
	tag = strings.TrimSpace(tag)
	if !strings.HasPrefix(tag, "<b 0x") || !strings.HasSuffix(tag, ">") || strings.Count(tag, "<") != 1 {
		return ""
	}
	pkt, err := hex.DecodeString(tag[5 : len(tag)-1])
	if err != nil || len(pkt) < 64 || pkt[0]&0xf0 != 0xc0 || binary.BigEndian.Uint32(pkt[1:5]) != 1 {
		return ""
	}
	plain, err := openInitial(pkt)
	if err != nil {
		return ""
	}
	parts := cryptoFrames(plain)
	if sni := sniFromCrypto(joinFrames(parts)); sni != "" {
		return sni
	}
	// Some generators send only the ClientHello pieces around the SNI (a
	// "cut" hello with gaps), so look for the extension in each piece.
	for _, b := range parts {
		if sni := findSNIExt(b); sni != "" {
			return sni
		}
	}
	return ""
}

// findSNIExt finds a server_name extension anywhere in b.
func findSNIExt(b []byte) string {
	for i := 0; i+9 <= len(b); i++ {
		if b[i] != 0 || b[i+1] != 0 || b[i+6] != 0 {
			continue
		}
		ext := int(binary.BigEndian.Uint16(b[i+2:]))
		list := int(binary.BigEndian.Uint16(b[i+4:]))
		name := int(binary.BigEndian.Uint16(b[i+7:]))
		if list != ext-2 || name != list-3 || name < 3 || i+9+name > len(b) {
			continue
		}
		d := string(b[i+9 : i+9+name])
		if isHostname(d) {
			return d
		}
	}
	return ""
}

func isHostname(d string) bool {
	if !strings.Contains(d, ".") {
		return false
	}
	for _, c := range d {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func initialKeys(dcid []byte) (key, iv, hp []byte, err error) {
	init, err := hkdf.Extract(sha256.New, dcid, quicV1Salt)
	if err != nil {
		return
	}
	cs, err := expandLabel(init, "client in", 32)
	if err != nil {
		return
	}
	if key, err = expandLabel(cs, "quic key", 16); err != nil {
		return
	}
	if iv, err = expandLabel(cs, "quic iv", 12); err != nil {
		return
	}
	hp, err = expandLabel(cs, "quic hp", 16)
	return
}

func expandLabel(secret []byte, label string, n int) ([]byte, error) {
	full := "tls13 " + label
	info := []byte{byte(n >> 8), byte(n), byte(len(full))}
	info = append(info, full...)
	info = append(info, 0)
	return hkdf.Expand(sha256.New, secret, string(info), n)
}

func openInitial(pkt []byte) ([]byte, error) {
	bad := errors.New("not a QUIC Initial")
	i := 5
	dl := int(pkt[i])
	i++
	if i+dl >= len(pkt) {
		return nil, bad
	}
	dcid := pkt[i : i+dl]
	i += dl
	sl := int(pkt[i])
	i += 1 + sl
	tl, n := readVarint(pkt, i)
	if n == 0 {
		return nil, bad
	}
	i += n + int(tl)
	ln, n := readVarint(pkt, i)
	if n == 0 {
		return nil, bad
	}
	i += n
	pnOff := i
	if pnOff+20 > len(pkt) || pnOff+int(ln) > len(pkt) {
		return nil, bad
	}
	key, iv, hp, err := initialKeys(dcid)
	if err != nil {
		return nil, err
	}
	hpb, _ := aes.NewCipher(hp)
	mask := make([]byte, 16)
	hpb.Encrypt(mask, pkt[pnOff+4:pnOff+20])
	first := pkt[0] ^ (mask[0] & 0x0f)
	pnLen := int(first&3) + 1
	hdr := append([]byte{first}, pkt[1:pnOff]...)
	var pn uint64
	for k := 0; k < pnLen; k++ {
		b := pkt[pnOff+k] ^ mask[1+k]
		hdr = append(hdr, b)
		pn = pn<<8 | uint64(b)
	}
	nonce := append([]byte(nil), iv...)
	for k := 0; k < 8; k++ {
		nonce[len(nonce)-1-k] ^= byte(pn >> (8 * k))
	}
	blk, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(blk)
	return aead.Open(nil, nonce, pkt[pnOff+pnLen:pnOff+int(ln)], hdr)
}

// cryptoFrames collects CRYPTO frame data by offset (PADDING/PING skipped).
func cryptoFrames(p []byte) map[uint64][]byte {
	parts := map[uint64][]byte{}
	for i := 0; i < len(p); {
		switch p[i] {
		case 0x00, 0x01:
			i++
		case 0x06:
			off, n := readVarint(p, i+1)
			if n == 0 {
				return parts
			}
			l, m := readVarint(p, i+1+n)
			if m == 0 {
				return parts
			}
			s := i + 1 + n + m
			if s+int(l) > len(p) {
				return parts
			}
			parts[off] = p[s : s+int(l)]
			i = s + int(l)
		default:
			i = len(p)
		}
	}
	return parts
}

// joinFrames concatenates frames contiguous from offset 0.
func joinFrames(parts map[uint64][]byte) []byte {
	var out []byte
	for off := uint64(0); ; {
		b, ok := parts[off]
		if !ok {
			break
		}
		out = append(out, b...)
		off += uint64(len(b))
	}
	return out
}

func sniFromCrypto(h []byte) string {
	// handshake header(4) version(2) random(32)
	if len(h) < 39 || h[0] != 1 {
		return ""
	}
	i := 38
	skip := func(lenBytes int) bool {
		if i+lenBytes > len(h) {
			return false
		}
		n := 0
		for k := 0; k < lenBytes; k++ {
			n = n<<8 | int(h[i+k])
		}
		i += lenBytes + n
		return i <= len(h)
	}
	if !skip(1) || !skip(2) || !skip(1) || i+2 > len(h) {
		return ""
	}
	end := i + 2 + int(binary.BigEndian.Uint16(h[i:]))
	i += 2
	for i+4 <= end && end <= len(h) {
		typ := binary.BigEndian.Uint16(h[i:])
		l := int(binary.BigEndian.Uint16(h[i+2:]))
		body := h[i+4 : min(i+4+l, len(h))]
		i += 4 + l
		if typ == 0 && len(body) >= 5 && body[2] == 0 {
			nl := int(binary.BigEndian.Uint16(body[3:]))
			if 5+nl <= len(body) {
				return string(body[5 : 5+nl])
			}
		}
	}
	return ""
}

// clientHello builds a Chromium-like TLS 1.3 ClientHello for QUIC.
func clientHello(sni string) []byte {
	ext := func(typ uint16, body []byte) []byte {
		b := binary.BigEndian.AppendUint16(nil, typ)
		b = binary.BigEndian.AppendUint16(b, uint16(len(body)))
		return append(b, body...)
	}
	u16list := func(vals ...uint16) []byte {
		b := binary.BigEndian.AppendUint16(nil, uint16(2*len(vals)))
		for _, v := range vals {
			b = binary.BigEndian.AppendUint16(b, v)
		}
		return b
	}

	sn := binary.BigEndian.AppendUint16(nil, uint16(len(sni)+3))
	sn = append(sn, 0)
	sn = binary.BigEndian.AppendUint16(sn, uint16(len(sni)))
	sn = append(sn, sni...)

	pub := randBytes(32)
	if k, err := ecdh.X25519().GenerateKey(rand.Reader); err == nil {
		pub = k.PublicKey().Bytes()
	}
	ks := binary.BigEndian.AppendUint16(nil, uint16(4+len(pub)))
	ks = binary.BigEndian.AppendUint16(ks, 0x001d)
	ks = binary.BigEndian.AppendUint16(ks, uint16(len(pub)))
	ks = append(ks, pub...)

	alpn := []byte{0, 3, 2, 'h', '3'}

	var tp []byte
	tpv := func(id uint64, v uint64) {
		val := appendVarint(nil, v)
		tp = appendVarint(tp, id)
		tp = appendVarint(tp, uint64(len(val)))
		tp = append(tp, val...)
	}
	tpv(0x01, 30000)            // max_idle_timeout
	tpv(0x03, 1472)             // max_udp_payload_size
	tpv(0x04, 15728640)         // initial_max_data
	tpv(0x05, 6291456)          // initial_max_stream_data_bidi_local
	tpv(0x06, 6291456)          // initial_max_stream_data_bidi_remote
	tpv(0x07, 6291456)          // initial_max_stream_data_uni
	tpv(0x08, 100)              // initial_max_streams_bidi
	tpv(0x09, 103)              // initial_max_streams_uni
	tp = appendVarint(tp, 0x0f) // initial_source_connection_id (empty)
	tp = appendVarint(tp, 0)

	exts := [][]byte{
		ext(0x0000, sn),
		ext(0x000a, u16list(0x001d, 0x0017, 0x0018)),
		ext(0x000d, u16list(0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601)),
		ext(0x002b, []byte{2, 0x03, 0x04}),
		ext(0x002d, []byte{1, 1}),
		ext(0x0033, ks),
		ext(0x0010, alpn),
		ext(0x0039, tp),
		ext(0x001b, []byte{2, 0, 2}), // compress_certificate: brotli
	}
	mrand.Shuffle(len(exts), func(i, j int) { exts[i], exts[j] = exts[j], exts[i] }) // Chromium permutes too
	var e []byte
	for _, x := range exts {
		e = append(e, x...)
	}

	body := []byte{0x03, 0x03}
	body = append(body, randBytes(32)...)
	body = append(body, 0)                                  // legacy_session_id (empty in QUIC)
	body = append(body, u16list(0x1301, 0x1302, 0x1303)...) // cipher suites
	body = append(body, 1, 0)                               // compression: null
	body = binary.BigEndian.AppendUint16(body, uint16(len(e)))
	body = append(body, e...)

	h := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(h, body...)
}

func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, 0x40|byte(v>>8), byte(v))
	case v < 1<<30:
		return append(b, 0x80|byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(b, 0xc0|byte(v>>56), byte(v>>48), byte(v>>40), byte(v>>32), byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}

func readVarint(b []byte, i int) (uint64, int) {
	if i >= len(b) {
		return 0, 0
	}
	n := 1 << (b[i] >> 6)
	if i+n > len(b) {
		return 0, 0
	}
	v := uint64(b[i] & 0x3f)
	for k := 1; k < n; k++ {
		v = v<<8 | uint64(b[i+k])
	}
	return v, n
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}
