package protocol

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

type DiscoveryResult struct {
	Protocol          string `json:"protocol"`
	SwitchName        string `json:"switch_name"`
	SwitchIP          string `json:"switch_ip"`
	Port              string `json:"port"`
	PortDescription   string `json:"port_description"`
	VLAN              int    `json:"vlan"`
	VoiceVLAN         int    `json:"voice_vlan,omitempty"`
	VoiceVLANSource   string `json:"voice_vlan_source,omitempty"`
	VoiceTagged       bool   `json:"voice_tagged,omitempty"`
	VoiceCoS          int    `json:"voice_cos,omitempty"`
	Model             string `json:"model"`
	ChassisID         string `json:"chassis_id"`
	SystemDescription string `json:"system_description"`
	SourceMAC         string `json:"source_mac"`
	NeighborType      string `json:"neighbor_type,omitempty"`
	IsPhone           bool   `json:"is_phone,omitempty"`
}

type PacketEnvelope struct {
	Protocol  string
	DstMAC    string
	SrcMAC    string
	Offset    int
	VLAN      int
}

func formatMAC(b []byte) string {
	if len(b) < 6 {
		return ""
	}
	return fmt.Sprintf("%02X-%02X-%02X-%02X-%02X-%02X", b[0], b[1], b[2], b[3], b[4], b[5])
}

func sanitizeASCII(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if c >= 32 && c <= 126 {
			sb.WriteByte(c)
		} else if c == '\n' || c == '\r' || c == '\t' {
			sb.WriteByte(' ')
		}
	}
	return strings.TrimSpace(sb.String())
}

func ParseEnvelope(data []byte) *PacketEnvelope {
	if len(data) < 14 {
		return nil
	}

	dst := formatMAC(data[0:6])
	src := formatMAC(data[6:12])
	etherType := binary.BigEndian.Uint16(data[12:14])
	offset := 14
	vlan := 0

	if (etherType == 0x8100 || etherType == 0x88A8) && len(data) >= 18 {
		vlan = int(binary.BigEndian.Uint16(data[14:16]) & 0x0FFF)
		etherType = binary.BigEndian.Uint16(data[16:18])
		offset = 18
	}

	if etherType == 0x88CC {
		return &PacketEnvelope{
			Protocol: "LLDP",
			DstMAC:   dst,
			SrcMAC:   src,
			Offset:   offset,
			VLAN:     vlan,
		}
	}

	if dst == "01-00-0C-CC-CC-CC" && len(data) >= offset+8 {
		snap := data[offset : offset+8]
		expectedSNAP := []byte{0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00}
		match := true
		for i := 0; i < 8; i++ {
			if snap[i] != expectedSNAP[i] {
				match = false
				break
			}
		}
		if match {
			return &PacketEnvelope{
				Protocol: "CDP",
				DstMAC:   dst,
				SrcMAC:   src,
				Offset:   offset + 8,
				VLAN:     vlan,
			}
		}
	}

	return nil
}

func ParseLLDP(data []byte) *DiscoveryResult {
	env := ParseEnvelope(data)
	if env == nil || env.Protocol != "LLDP" {
		return nil
	}

	res := &DiscoveryResult{
		Protocol:  "LLDP",
		SourceMAC: env.SrcMAC,
		ChassisID: env.SrcMAC,
		VLAN:      env.VLAN,
	}

	offset := env.Offset
	var mgmtAddrs []string
	seenLLDPMEDVoice := false

	for offset+2 <= len(data) {
		hdr := binary.BigEndian.Uint16(data[offset : offset+2])
		tlvType := int(hdr >> 9)
		tlvLen := int(hdr & 0x01FF)
		offset += 2

		if tlvType == 0 || offset+tlvLen > len(data) {
			break
		}

		body := data[offset : offset+tlvLen]
		offset += tlvLen

		switch tlvType {
		case 1:
			if len(body) >= 2 {
				if body[0] == 4 && len(body) >= 7 {
					res.ChassisID = formatMAC(body[1:7])
				} else {
					res.ChassisID = sanitizeASCII(body[1:])
				}
			}
		case 2:
			if len(body) >= 2 {
				if body[0] == 3 && len(body) >= 7 {
					res.Port = formatMAC(body[1:7])
				} else {
					res.Port = sanitizeASCII(body[1:])
				}
			}
		case 4:
			res.PortDescription = sanitizeASCII(body)
		case 5:
			res.SwitchName = sanitizeASCII(body)
		case 6:
			res.SystemDescription = sanitizeASCII(body)
		case 7:
			// System Capabilities TLV (IEEE 802.1AB 9.5.8): Supported (2 bytes) + Enabled (2 bytes)
			if len(body) >= 4 {
				supportedCaps := binary.BigEndian.Uint16(body[0:2])
				enabledCaps := binary.BigEndian.Uint16(body[2:4])
				if enabledCaps == 0 {
					enabledCaps = supportedCaps
				}
				if enabledCaps&0x0020 != 0 {
					res.IsPhone = true
					res.NeighborType = "phone"
				} else if enabledCaps&0x0004 != 0 {
					res.NeighborType = "switch"
				} else if enabledCaps&0x0010 != 0 {
					res.NeighborType = "router"
				} else if enabledCaps&0x0008 != 0 {
					res.NeighborType = "ap"
				}
			}
		case 8:
			// Management Address TLV (IEEE 802.1AB 9.5.9)
			// body[0] = Address length (k)
			// body[1] = Subtype (1 = IPv4, 2 = IPv6)
			// body[2...] = IP address octets
			if len(body) >= 6 {
				addrSubtype := int(body[1])
				if addrSubtype == 1 {
					ip := net.IP(body[2:6])
					if ip.To4() != nil && !ip.IsUnspecified() {
						mgmtAddrs = append(mgmtAddrs, ip.String())
					}
				} else if addrSubtype == 2 && len(body) >= 18 {
					ip := net.IP(body[2:18])
					if !ip.IsUnspecified() {
						mgmtAddrs = append(mgmtAddrs, ip.String())
					}
				}
			}
		case 127:
			if len(body) >= 4 {
				oui := fmt.Sprintf("%02X-%02X-%02X", body[0], body[1], body[2])
				subtype := body[3]
				if oui == "00-80-C2" && subtype == 1 && len(body) >= 6 {
					res.VLAN = int(binary.BigEndian.Uint16(body[4:6]))
				} else if oui == "00-80-C2" && subtype == 3 && len(body) >= 6 && res.VLAN == 0 {
					res.VLAN = int(binary.BigEndian.Uint16(body[4:6]))
				} else if oui == "00-12-BB" && subtype == 10 && len(body) > 4 {
					res.Model = sanitizeASCII(body[4:])
				} else if oui == "00-12-BB" && subtype == 2 && len(body) >= 8 {
					// LLDP-MED Network Policy (ANSI/TIA-1057)
					appType := body[4]
					unknown := (body[5] & 0x80) != 0
					if !unknown {
						tagged := (body[5] & 0x40) != 0
						vlanID := (int(binary.BigEndian.Uint16(body[5:7])) & 0x1FFE) >> 1
						cos := (int(binary.BigEndian.Uint16(body[6:8])) & 0x01C0) >> 6
						if tagged && vlanID > 0 && vlanID < 4095 {
							if appType == 1 {
								res.VoiceVLAN = vlanID
								res.VoiceTagged = tagged
								res.VoiceCoS = cos
								res.VoiceVLANSource = "LLDP-MED"
								seenLLDPMEDVoice = true
							} else if appType == 5 && !seenLLDPMEDVoice && res.VoiceVLANSource != "LLDP-MED" {
								res.VoiceVLAN = vlanID
								res.VoiceTagged = tagged
								res.VoiceCoS = cos
								res.VoiceVLANSource = "LLDP-MED"
							}
						}
					}
				} else if oui == "00-E0-FC" && subtype == 3 && len(body) >= 6 && res.VoiceVLAN == 0 {
					// Huawei Voice VLAN TLV (low-confidence fallback; never overwrites LLDP-MED)
					vlan := int(binary.BigEndian.Uint16(body[4:6]) & 0x0FFF)
					if vlan > 0 && vlan < 4095 {
						res.VoiceVLAN = vlan
						res.VoiceTagged = true
						res.VoiceVLANSource = "Huawei-LLDP"
					}
				}
			}
		}
	}

	for _, addr := range mgmtAddrs {
		if strings.Contains(addr, ".") {
			res.SwitchIP = addr
			break
		}
	}
	if res.SwitchIP == "" && len(mgmtAddrs) > 0 {
		res.SwitchIP = mgmtAddrs[0]
	}

	// Normalizaciones y fallbacks inteligentes
	if res.Port == "" && res.PortDescription != "" {
		res.Port = res.PortDescription
	} else if res.PortDescription == "" && res.Port != "" {
		res.PortDescription = res.Port
	}

	if res.Model == "" && res.SystemDescription != "" {
		res.Model = ExtractModelFromDescription(res.SystemDescription)
	}

	if res.SwitchName == "" {
		if res.Model != "" {
			res.SwitchName = res.Model
		} else if res.SystemDescription != "" {
			res.SwitchName = ExtractFirstLine(res.SystemDescription)
		} else if res.ChassisID != "" {
			res.SwitchName = fmt.Sprintf("Switch (%s)", res.ChassisID)
		} else {
			res.SwitchName = fmt.Sprintf("Switch (%s)", env.SrcMAC)
		}
	}

	applyPhoneFallbackHeuristic(res)

	return res
}

// ExtractModelFromDescription extrae el modelo de hardware de la descripción del sistema
func ExtractModelFromDescription(desc string) string {
	desc = strings.TrimSpace(desc)
	if desc == "" {
		return ""
	}

	// Huawei VRP (e.g., "(S5720-28P-PWR-LI-AC V200R011C10SPC600)" o "Huawei ... S5720...")
	if strings.Contains(strings.ToLower(desc), "huawei") || strings.Contains(desc, "VRP") {
		if start := strings.Index(desc, "("); start != -1 {
			if end := strings.Index(desc[start:], ")"); end != -1 {
				inside := desc[start+1 : start+end]
				parts := strings.Fields(inside)
				if len(parts) > 0 && len(parts[0]) >= 4 {
					return "Huawei " + parts[0]
				}
			}
		}
		for _, w := range strings.Fields(desc) {
			wClean := strings.Trim(w, "(,;:)[]")
			if strings.HasPrefix(wClean, "S5") || strings.HasPrefix(wClean, "S6") || strings.HasPrefix(wClean, "S7") || strings.HasPrefix(wClean, "CE") {
				return "Huawei " + wClean
			}
		}
		return "Huawei Switch"
	}

	// Cisco IOS
	if strings.Contains(strings.ToLower(desc), "cisco") {
		if start := strings.Index(desc, "("); start != -1 {
			if end := strings.Index(desc[start:], ")"); end != -1 {
				inside := desc[start+1 : start+end]
				if strings.Contains(inside, "C29") || strings.Contains(inside, "C35") || strings.Contains(inside, "C38") || strings.Contains(inside, "C92") || strings.Contains(inside, "C93") || strings.Contains(inside, "CAT") {
					return "Cisco " + inside
				}
			}
		}
		for _, w := range strings.Fields(desc) {
			wClean := strings.Trim(w, "(,;:)[]")
			if strings.HasPrefix(wClean, "C29") || strings.HasPrefix(wClean, "C35") || strings.HasPrefix(wClean, "C38") || strings.HasPrefix(wClean, "C92") || strings.HasPrefix(wClean, "C93") || strings.HasPrefix(wClean, "WS-C") {
				return "Cisco " + wClean
			}
		}
		return "Cisco Switch"
	}

	// HP / Aruba
	if strings.Contains(strings.ToLower(desc), "aruba") || strings.Contains(strings.ToLower(desc), "procurve") || strings.Contains(strings.ToLower(desc), "hp ") {
		lines := strings.Split(desc, "\n")
		first := strings.TrimSpace(lines[0])
		if len(first) > 40 {
			first = first[:40]
		}
		return first
	}

	return ExtractFirstLine(desc)
}

// ExtractFirstLine devuelve la primera línea limpia de un texto
func ExtractFirstLine(s string) string {
	s = strings.TrimSpace(s)
	lines := strings.Split(s, "\n")
	first := strings.TrimSpace(lines[0])
	if len(first) > 50 {
		return first[:50] + "..."
	}
	return first
}

func ParseCDP(data []byte) *DiscoveryResult {
	env := ParseEnvelope(data)
	if env == nil || env.Protocol != "CDP" {
		return nil
	}

	offset := env.Offset
	if offset+4 > len(data) {
		return nil
	}

	res := &DiscoveryResult{
		Protocol:  "CDP",
		SourceMAC: env.SrcMAC,
		ChassisID: env.SrcMAC,
		VLAN:      env.VLAN,
	}

	offset += 4
	var addrs []string

	for offset+4 <= len(data) {
		tlvType := binary.BigEndian.Uint16(data[offset : offset+2])
		tlvLen := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))

		if tlvLen < 4 || offset+tlvLen > len(data) {
			break
		}

		body := data[offset+4 : offset+tlvLen]
		offset += tlvLen

		switch tlvType {
		case 0x0001:
			res.SwitchName = sanitizeASCII(body)
		case 0x0002, 0x0016:
			parsed := parseCDPAddresses(body)
			addrs = append(addrs, parsed...)
		case 0x0003:
			res.Port = sanitizeASCII(body)
		case 0x0004:
			// CDP Capabilities (4 bytes)
			if len(body) >= 4 {
				caps := binary.BigEndian.Uint32(body[0:4])
				if caps&0x0080 != 0 {
					res.IsPhone = true
					res.NeighborType = "phone"
				} else if caps&0x0008 != 0 {
					res.NeighborType = "switch"
				} else if caps&0x0001 != 0 {
					res.NeighborType = "router"
				}
			}
		case 0x0005:
			res.SystemDescription = sanitizeASCII(body)
		case 0x0006:
			res.Model = sanitizeASCII(body)
		case 0x000A:
			if len(body) >= 2 {
				res.VLAN = int(binary.BigEndian.Uint16(body[0:2]))
			}
		case 0x000E:
			// Cisco VoIP VLAN Reply: Appliance Type (1 byte) + VLAN ID (2 bytes)
			if len(body) >= 3 {
				vlan := int(binary.BigEndian.Uint16(body[1:3]) & 0x0FFF)
				if vlan > 0 && vlan < 4095 {
					res.VoiceVLAN = vlan
					res.VoiceTagged = true
					res.VoiceVLANSource = "CDP-VoIP"
				}
			}
		}
	}

	for _, addr := range addrs {
		if strings.Contains(addr, ".") {
			res.SwitchIP = addr
			break
		}
	}
	if res.SwitchIP == "" && len(addrs) > 0 {
		res.SwitchIP = addrs[0]
	}

	applyPhoneFallbackHeuristic(res)

	return res
}

// applyPhoneFallbackHeuristic detects IP phones when capability TLVs are absent.
func applyPhoneFallbackHeuristic(res *DiscoveryResult) {
	if res.IsPhone || res.NeighborType != "" {
		return
	}
	nameUpper := strings.ToUpper(strings.TrimSpace(res.SwitchName))
	if strings.HasPrefix(nameUpper, "SEP") {
		res.IsPhone = true
		res.NeighborType = "phone"
		return
	}
	combined := strings.ToLower(res.Model + " " + res.SystemDescription)
	for _, kw := range []string{"ip phone", "yealink", "polycom", "grandstream", "fanvil", "avaya", "cisco cp-"} {
		if strings.Contains(combined, kw) {
			res.IsPhone = true
			res.NeighborType = "phone"
			return
		}
	}
}

func parseCDPAddresses(data []byte) []string {
	var result []string
	if len(data) < 4 {
		return result
	}

	count := int(binary.BigEndian.Uint32(data[0:4]))
	offset := 4

	for i := 0; i < count; i++ {
		if offset+2 > len(data) {
			break
		}
		protoLen := int(data[offset+1])
		offset += 2

		if offset+protoLen > len(data) {
			break
		}
		offset += protoLen

		if offset+2 > len(data) {
			break
		}
		addrLen := int(binary.BigEndian.Uint16(data[offset : offset+2]))
		offset += 2

		if addrLen <= 0 || offset+addrLen > len(data) {
			break
		}
		addrBytes := data[offset : offset+addrLen]
		offset += addrLen

		if addrLen == 4 || addrLen == 16 {
			result = append(result, net.IP(addrBytes).String())
		}
	}

	return result
}

