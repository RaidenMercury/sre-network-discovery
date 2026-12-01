package capture

import (
	"encoding/binary"
	"fmt"

	"github.com/RaidenMercury/sre-network-discovery/pkg/protocol"
)

const (
	pcapngBlockSHB = 0x0A0D0D0A
	pcapngBlockSPB = 0x00000003
	pcapngBlockEPB = 0x00000006

	pcapngBOMLittle = 0x1A2B3C4D
	pcapngBOMBig    = 0x4D3C2B1A

	pcapMagicLittleBE = 0xD4C3B2A1
	pcapMagicBigBE    = 0xA1B2C3D4
)

// ExtractFramesFromPcapNG extracts raw Ethernet frames from PCAPNG (SHB + EPB/SPB)
// or classic PCAP byte streams without CGO or external dependencies.
func ExtractFramesFromPcapNG(data []byte) ([][]byte, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("datos de captura demasiado cortos (%d bytes)", len(data))
	}

	magicBE := binary.BigEndian.Uint32(data[0:4])
	if magicBE == pcapMagicLittleBE || magicBE == pcapMagicBigBE {
		var order binary.ByteOrder = binary.BigEndian
		if magicBE == pcapMagicLittleBE {
			order = binary.LittleEndian
		}
		return extractFramesFromPCAP(data, order)
	}

	if binary.LittleEndian.Uint32(data[0:4]) != pcapngBlockSHB {
		return nil, fmt.Errorf("formato de captura no reconocido (encabezado 0x%08x)", magicBE)
	}

	var order binary.ByteOrder = binary.LittleEndian
	var frames [][]byte

	offset := 0
	for offset+12 <= len(data) {
		// SHB block type (0x0A0D0D0A) is palindromic across endianness; inspect BOM first.
		if binary.LittleEndian.Uint32(data[offset:offset+4]) == pcapngBlockSHB {
			bom := binary.LittleEndian.Uint32(data[offset+8 : offset+12])
			switch bom {
			case pcapngBOMLittle:
				order = binary.LittleEndian
			case pcapngBOMBig:
				order = binary.BigEndian
			}
		}

		blockType := order.Uint32(data[offset : offset+4])
		blockTotalLen := order.Uint32(data[offset+4 : offset+8])

		if blockTotalLen < 12 || uint64(blockTotalLen) > uint64(len(data)-offset) {
			if offset == 0 {
				return nil, fmt.Errorf("bloque PCAPNG inicial inválido o truncado")
			}
			break
		}

		body := data[offset+8 : offset+int(blockTotalLen)-4]

		switch blockType {
		case pcapngBlockEPB:
			if len(body) >= 20 {
				capLen := order.Uint32(body[12:16])
				if capLen > 0 && uint64(capLen) <= uint64(len(body)-20) {
					frame := make([]byte, capLen)
					copy(frame, body[20:20+capLen])
					frames = append(frames, frame)
				}
			}
		case pcapngBlockSPB:
			if len(body) > 4 {
				pkt := body[4:]
				if origLen := order.Uint32(body[0:4]); origLen > 0 && uint64(origLen) < uint64(len(pkt)) {
					pkt = pkt[:origLen]
				}
				frame := make([]byte, len(pkt))
				copy(frame, pkt)
				frames = append(frames, frame)
			}
		}

		offset += int(blockTotalLen)
	}

	return frames, nil
}

func extractFramesFromPCAP(data []byte, order binary.ByteOrder) ([][]byte, error) {
	if len(data) < 24 {
		return nil, fmt.Errorf("encabezado PCAP truncado (%d bytes)", len(data))
	}

	var frames [][]byte
	offset := 24
	for offset+16 <= len(data) {
		inclLen := order.Uint32(data[offset+8 : offset+12])
		offset += 16
		if uint64(inclLen) > uint64(len(data)-offset) {
			break
		}
		if inclLen > 0 {
			frame := make([]byte, inclLen)
			copy(frame, data[offset:offset+int(inclLen)])
			frames = append(frames, frame)
		}
		offset += int(inclLen)
	}

	return frames, nil
}

// ParseRawFrames decodes raw Ethernet frames into deduplicated LLDP/CDP discovery results.
func ParseRawFrames(frames [][]byte) []protocol.DiscoveryResult {
	var results []protocol.DiscoveryResult
	seenKeys := make(map[string]bool)

	for _, raw := range frames {
		env := protocol.ParseEnvelope(raw)
		if env == nil {
			continue
		}

		var res *protocol.DiscoveryResult
		switch env.Protocol {
		case "LLDP":
			res = protocol.ParseLLDP(raw)
		case "CDP":
			res = protocol.ParseCDP(raw)
		}

		if res != nil && (res.SwitchName != "" || res.Port != "" || res.ChassisID != "" || res.SourceMAC != "") {
			key := fmt.Sprintf("%s/%s/%s", res.Protocol, res.SourceMAC, res.Port)
			if !seenKeys[key] {
				seenKeys[key] = true
				results = append(results, *res)
			}
		}
	}

	return results
}
