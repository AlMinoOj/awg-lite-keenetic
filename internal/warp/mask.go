package warp

import "maps"

// A Mask makes the first packets of a connection look like something else.
// Everything that depends on which masks there are goes through this table: to
// add one, add an entry.
type Mask struct {
	Kind string `json:"kind"` // stored as the mask mode
	Name string `json:"name"`
	Desc string `json:"desc"`

	// tags generates I1 and, if the mask needs them, the following I-packets.
	tags func(d Domains) []string
	// label recognises an I-packet of this mask and names it for the user; ""
	// if it is not one.
	label func(tag string) string
}

// MaskAuto is the mask mode that lets a search try every mask.
const MaskAuto = ""

const (
	MaskQUIC   = "quic"
	MaskWebRTC = "webrtc"
)

var masks = []Mask{
	{Kind: MaskQUIC, Name: "QUIC", Desc: "настоящий сайт (SNI)",
		tags:  func(d Domains) []string { return []string{d.QUICSignature()} },
		label: MaskSNI},
	{Kind: MaskWebRTC, Name: "WebRTC", Desc: "проверка связи звонка (STUN)",
		tags: func(Domains) []string { return WebRTCSignatures(2) },
		label: func(tag string) string {
			if isICECheck(tag) {
				return "WebRTC"
			}
			return ""
		}},
}

// Masks lists the masks, in the order a search prefers them.
func Masks() []Mask { return masks }

// Templates are ready-made I1 packets the user can put in by hand.
func Templates(d Domains) map[string]string {
	out := map[string]string{"DNS": SigDNS, "STUN": SigSTUN, "SIP": SigSIP}
	for _, m := range masks {
		out[m.Name] = m.tags(d)[0]
	}
	return out
}

// maskOf tells which mask generated an I-packet.
func maskOf(tag string) (m Mask, label string, ok bool) {
	for _, m := range masks {
		if l := m.label(tag); l != "" {
			return m, l, true
		}
	}
	return Mask{}, "", false
}

// MaskKind is the kind of the mask an I-packet belongs to, "" if none.
func MaskKind(tag string) string {
	m, _, _ := maskOf(tag)
	return m.Kind
}

// MaskLabel is a short human label of an I1 disguise: the site of a QUIC mask,
// "WebRTC", or "" without a known mask.
func MaskLabel(tag string) string {
	_, label, _ := maskOf(tag)
	return label
}

func maskByKind(kind string) (Mask, bool) {
	for _, m := range masks {
		if m.Kind == kind {
			return m, true
		}
	}
	return Mask{}, false
}

// ValidMaskMode reports whether a tunnel can have this mask mode.
func ValidMaskMode(mode string) bool {
	_, ok := maskByKind(mode)
	return ok || mode == MaskAuto
}

var iTags = []string{"i1", "i2", "i3", "i4", "i5"}

// wear returns params with a fresh disguise. own are the I-packets the profile
// itself has: those come back where the previous mask had taken their place.
func (m Mask) wear(params, own map[string]string, d Domains) map[string]string {
	out := maps.Clone(params)
	if out == nil {
		out = map[string]string{}
	}
	tags := m.tags(d)
	for i, k := range iTags {
		if i < len(tags) {
			out[k] = tags[i]
		} else if MaskKind(out[k]) != "" {
			delete(out, k)
			if v := own[k]; v != "" && MaskKind(v) == "" {
				out[k] = v
			}
		}
	}
	return out
}
