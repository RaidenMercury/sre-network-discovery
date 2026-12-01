package capture

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func buildTestLLDPFrame(switchName, port string, dataVLAN int, voiceMedTLV []byte) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E})
	buf.Write([]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	_ = binary.Write(&buf, binary.BigEndian, uint16(0x88CC))

	putTLV := func(tlvType int, body []byte) {
		hdr := uint16(tlvType<<9) | uint16(len(body)&0x01FF)
		_ = binary.Write(&buf, binary.BigEndian, hdr)
		buf.Write(body)
	}

	putTLV(1, []byte{4, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	putTLV(2, append([]byte{5}, []byte(port)...))
	putTLV(5, []byte(switchName))
	if dataVLAN > 0 {
		pvid := make([]byte, 6)
		copy(pvid[:4], []byte{0x00, 0x80, 0xC2, 0x01})
		binary.BigEndian.PutUint16(pvid[4:6], uint16(dataVLAN))
		putTLV(127, pvid)
	}
	if len(voiceMedTLV) > 0 {
		putTLV(127, voiceMedTLV)
	}
	// End of LLDPDU
	putTLV(0, nil)
	return buf.Bytes()
}

func buildTestCDPFrame(switchName, port, model string, vlan int) []byte {
	var payload bytes.Buffer
	payload.Write([]byte{0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00})
	// CDP version=2, TTL=180, checksum=0
	payload.Write([]byte{0x02, 180, 0x00, 0x00})

	putTLV := func(tlvType uint16, body []byte) {
		_ = binary.Write(&payload, binary.BigEndian, tlvType)
		_ = binary.Write(&payload, binary.BigEndian, uint16(len(body)+4))
		payload.Write(body)
	}

	putTLV(0x0001, []byte(switchName))
	putTLV(0x0003, []byte(port))
	putTLV(0x0006, []byte(model))
	if vlan > 0 {
		v := make([]byte, 2)
		binary.BigEndian.PutUint16(v, uint16(vlan))
		putTLV(0x000A, v)
	}

	var frame bytes.Buffer
	frame.Write([]byte{0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC})
	frame.Write([]byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF})
	_ = binary.Write(&frame, binary.BigEndian, uint16(payload.Len()))
	frame.Write(payload.Bytes())
	return frame.Bytes()
}

func wrapPcapNGBlock(order binary.ByteOrder, blockType uint32, body []byte) []byte {
	pad := (4 - (len(body) % 4)) % 4
	totalLen := uint32(12 + len(body) + pad)

	var out bytes.Buffer
	_ = binary.Write(&out, order, blockType)
	_ = binary.Write(&out, order, totalLen)
	out.Write(body)
	for i := 0; i < pad; i++ {
		out.WriteByte(0)
	}
	_ = binary.Write(&out, order, totalLen)
	return out.Bytes()
}

func buildPcapNGSHB(order binary.ByteOrder) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, order, uint32(0x1A2B3C4D)) // Byte-Order Magic
	_ = binary.Write(&body, order, uint16(1))          // Major
	_ = binary.Write(&body, order, uint16(0))          // Minor
	_ = binary.Write(&body, order, int64(-1))          // Section Length (unspecified)
	return wrapPcapNGBlock(order, pcapngBlockSHB, body.Bytes())
}

func buildPcapNGEPB(order binary.ByteOrder, pkt []byte) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, order, uint32(0))        // Interface ID
	_ = binary.Write(&body, order, uint32(0))        // Timestamp High
	_ = binary.Write(&body, order, uint32(0))        // Timestamp Low
	_ = binary.Write(&body, order, uint32(len(pkt))) // Captured Packet Length
	_ = binary.Write(&body, order, uint32(len(pkt))) // Original Packet Length
	body.Write(pkt)
	return wrapPcapNGBlock(order, pcapngBlockEPB, body.Bytes())
}

func buildPcapNGSPB(order binary.ByteOrder, pkt []byte) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, order, uint32(len(pkt))) // Original Packet Length
	body.Write(pkt)
	return wrapPcapNGBlock(order, pcapngBlockSPB, body.Bytes())
}

func buildClassicPCAP(order binary.ByteOrder, pkts ...[]byte) []byte {
	var out bytes.Buffer
	_ = binary.Write(&out, order, uint32(0xA1B2C3D4))
	_ = binary.Write(&out, order, uint16(2))
	_ = binary.Write(&out, order, uint16(4))
	_ = binary.Write(&out, order, int32(0))
	_ = binary.Write(&out, order, uint32(0))
	_ = binary.Write(&out, order, uint32(65535))
	_ = binary.Write(&out, order, uint32(1))

	for _, pkt := range pkts {
		_ = binary.Write(&out, order, uint32(0))
		_ = binary.Write(&out, order, uint32(0))
		_ = binary.Write(&out, order, uint32(len(pkt)))
		_ = binary.Write(&out, order, uint32(len(pkt)))
		out.Write(pkt)
	}
	return out.Bytes()
}

func TestExtractAndParsePcapNG_LLDPAndCDP(t *testing.T) {
	// LLDP with Data VLAN 210 + LLDP-MED Voice VLAN 206 (Tagged, CoS 5, DSCP 46)
	lldpFrame := buildTestLLDPFrame("SW-ACC-210", "Gi1/0/12", 210, []byte{0x00, 0x12, 0xBB, 2, 1, 0x41, 0x9D, 0x6E})
	cdpFrame := buildTestCDPFrame("CISCO-CORE-01", "GigabitEthernet0/24", "WS-C3650-48PD", 40)

	for _, tc := range []struct {
		name  string
		order binary.ByteOrder
	}{
		{"LittleEndian", binary.LittleEndian},
		{"BigEndian", binary.BigEndian},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var pcapng bytes.Buffer
			pcapng.Write(buildPcapNGSHB(tc.order))
			pcapng.Write(buildPcapNGEPB(tc.order, lldpFrame))
			pcapng.Write(buildPcapNGEPB(tc.order, cdpFrame))
			// Duplicate LLDP frame to verify deduplication in ParseRawFrames
			pcapng.Write(buildPcapNGEPB(tc.order, lldpFrame))

			frames, err := ExtractFramesFromPcapNG(pcapng.Bytes())
			if err != nil {
				t.Fatalf("ExtractFramesFromPcapNG failed: %v", err)
			}
			if len(frames) != 3 {
				t.Fatalf("expected 3 extracted frames, got %d", len(frames))
			}

			results := ParseRawFrames(frames)
			if len(results) != 2 {
				t.Fatalf("expected 2 deduplicated discovery results, got %d", len(results))
			}

			lldpRes := results[0]
			if lldpRes.Protocol != "LLDP" || lldpRes.SwitchName != "SW-ACC-210" || lldpRes.Port != "Gi1/0/12" {
				t.Fatalf("unexpected LLDP identity: %+v", lldpRes)
			}
			if lldpRes.VLAN != 210 {
				t.Errorf("expected Data VLAN 210, got %d", lldpRes.VLAN)
			}
			if lldpRes.VoiceVLAN != 206 || !lldpRes.VoiceTagged || lldpRes.VoiceCoS != 5 || lldpRes.VoiceVLANSource != "LLDP-MED" {
				t.Errorf("expected Voice VLAN 206 Tagged CoS 5 LLDP-MED, got VLAN=%d Tagged=%v CoS=%d Source=%s",
					lldpRes.VoiceVLAN, lldpRes.VoiceTagged, lldpRes.VoiceCoS, lldpRes.VoiceVLANSource)
			}

			cdpRes := results[1]
			if cdpRes.Protocol != "CDP" || cdpRes.SwitchName != "CISCO-CORE-01" || cdpRes.Port != "GigabitEthernet0/24" || cdpRes.Model != "WS-C3650-48PD" || cdpRes.VLAN != 40 {
				t.Fatalf("unexpected CDP result: %+v", cdpRes)
			}
		})
	}
}

func TestExtractFromPcapNG_SimplePacketBlock(t *testing.T) {
	lldpFrame := buildTestLLDPFrame("SW-SPB-01", "Eth1/1", 210, nil)
	var pcapng bytes.Buffer
	pcapng.Write(buildPcapNGSHB(binary.LittleEndian))
	pcapng.Write(buildPcapNGSPB(binary.LittleEndian, lldpFrame))

	frames, err := ExtractFramesFromPcapNG(pcapng.Bytes())
	if err != nil {
		t.Fatalf("ExtractFramesFromPcapNG SPB failed: %v", err)
	}
	if len(frames) != 1 {
		t.Fatalf("expected 1 SPB frame, got %d", len(frames))
	}
	results := ParseRawFrames(frames)
	if len(results) != 1 || results[0].SwitchName != "SW-SPB-01" || results[0].VLAN != 210 {
		t.Fatalf("unexpected SPB parsed result: %+v", results)
	}
}

func TestExtractFromClassicPCAP_LLDP(t *testing.T) {
	lldpFrame := buildTestLLDPFrame("SW-PCAP-01", "Gi0/1", 210, []byte{0x00, 0x12, 0xBB, 2, 1, 0x41, 0x9D, 0x6E})

	for _, tc := range []struct {
		name  string
		order binary.ByteOrder
	}{
		{"LittleEndian", binary.LittleEndian},
		{"BigEndian", binary.BigEndian},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildClassicPCAP(tc.order, lldpFrame)
			frames, err := ExtractFramesFromPcapNG(raw)
			if err != nil {
				t.Fatalf("ExtractFramesFromPcapNG classic PCAP failed: %v", err)
			}
			if len(frames) != 1 {
				t.Fatalf("expected 1 frame, got %d", len(frames))
			}
			results := ParseRawFrames(frames)
			if len(results) != 1 {
				t.Fatalf("expected 1 parsed result, got %d", len(results))
			}
			if results[0].SwitchName != "SW-PCAP-01" || results[0].VLAN != 210 || results[0].VoiceVLAN != 206 {
				t.Fatalf("unexpected parsed PCAP result: %+v", results[0])
			}
		})
	}
}

func TestExtractFramesFromPcapNG_MalformedAndTruncated(t *testing.T) {
	lldpFrame := buildTestLLDPFrame("SW-VALID-01", "Gi1/0/1", 210, nil)
	shb := buildPcapNGSHB(binary.LittleEndian)
	epb := buildPcapNGEPB(binary.LittleEndian, lldpFrame)

	// EPB with out-of-bounds capLen (0xFFFFFFFF)
	badCapLenEPB := buildPcapNGEPB(binary.LittleEndian, lldpFrame)
	binary.LittleEndian.PutUint32(badCapLenEPB[20:24], 0xFFFFFFFF)

	// Block with blockTotalLen < 12
	tinyBlock := make([]byte, 12)
	binary.LittleEndian.PutUint32(tinyBlock[0:4], pcapngBlockEPB)
	binary.LittleEndian.PutUint32(tinyBlock[4:8], 8)

	cases := []struct {
		name       string
		data       []byte
		wantErr    bool
		wantFrames int
	}{
		{"Empty", nil, true, 0},
		{"TooShort", []byte{0x0A, 0x0D, 0x0D, 0x0A, 0x10}, true, 0},
		{"UnknownMagic", []byte("NOT_A_PCAPNG_FILE_HEADER"), true, 0},
		{"TruncatedSHB", shb[:16], true, 0},
		{"TruncatedClassicPCAPHeader", []byte{0xD4, 0xC3, 0xB2, 0xA1, 0, 0, 0, 0, 0, 0, 0, 0}, true, 0},
		{"ValidSHBPlusTruncatedEPB", append(append([]byte{}, shb...), epb[:len(epb)-6]...), false, 0},
		{"ValidFrameThenTruncatedEPB", append(append(append([]byte{}, shb...), epb...), epb[:16]...), false, 1},
		{"OversizedCapLenIgnored", append(append([]byte{}, shb...), badCapLenEPB...), false, 0},
		{"BlockTotalLenLessThan12", append(append([]byte{}, shb...), tinyBlock...), false, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			frames, err := ExtractFramesFromPcapNG(tc.data)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected graceful handling without error for %s, got %v", tc.name, err)
			}
			if len(frames) != tc.wantFrames {
				t.Fatalf("expected %d frames for %s, got %d", tc.wantFrames, tc.name, len(frames))
			}
		})
	}
}
