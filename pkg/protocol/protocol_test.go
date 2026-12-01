package protocol

import (
	"encoding/binary"
	"testing"
)

func TestParseEnvelopeLLDP(t *testing.T) {
	packet := make([]byte, 60)
	copy(packet[0:6], []byte{0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E})
	copy(packet[6:12], []byte{0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E})
	binary.BigEndian.PutUint16(packet[12:14], 0x88CC)

	env := ParseEnvelope(packet)
	if env == nil {
		t.Fatal("expected non-nil envelope")
	}
	if env.Protocol != "LLDP" {
		t.Errorf("expected LLDP, got %s", env.Protocol)
	}
	if env.SrcMAC != "00-1A-2B-3C-4D-5E" {
		t.Errorf("unexpected SrcMAC: %s", env.SrcMAC)
	}
	if env.Offset != 14 {
		t.Errorf("expected offset 14, got %d", env.Offset)
	}
}

func TestParseEnvelopeVlanLLDP(t *testing.T) {
	packet := make([]byte, 60)
	copy(packet[0:6], []byte{0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E})
	copy(packet[6:12], []byte{0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E})
	binary.BigEndian.PutUint16(packet[12:14], 0x8100)
	binary.BigEndian.PutUint16(packet[14:16], 120)
	binary.BigEndian.PutUint16(packet[16:18], 0x88CC)

	env := ParseEnvelope(packet)
	if env == nil {
		t.Fatal("expected non-nil envelope")
	}
	if env.VLAN != 120 {
		t.Errorf("expected VLAN 120, got %d", env.VLAN)
	}
	if env.Offset != 18 {
		t.Errorf("expected offset 18, got %d", env.Offset)
	}
}

func TestParseLLDP(t *testing.T) {
	packet := make([]byte, 100)
	copy(packet[0:6], []byte{0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E})
	copy(packet[6:12], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	binary.BigEndian.PutUint16(packet[12:14], 0x88CC)

	offset := 14
	putTLV := func(tlvType int, body []byte) {
		hdr := uint16(tlvType<<9) | uint16(len(body)&0x01FF)
		binary.BigEndian.PutUint16(packet[offset:offset+2], hdr)
		offset += 2
		copy(packet[offset:], body)
		offset += len(body)
	}

	putTLV(1, append([]byte{4}, []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}...))
	putTLV(2, append([]byte{5}, []byte("Gi1/0/1")...))
	putTLV(4, []byte("Access Port"))
	putTLV(5, []byte("SW-CORE-01"))
	putTLV(6, []byte("Cisco IOS 15.2"))

	res := ParseLLDP(packet[:offset])
	if res == nil {
		t.Fatal("expected non-nil LLDP result")
	}
	if res.SwitchName != "SW-CORE-01" {
		t.Errorf("expected SwitchName SW-CORE-01, got %s", res.SwitchName)
	}
	if res.Port != "Gi1/0/1" {
		t.Errorf("expected Port Gi1/0/1, got %s", res.Port)
	}
	if res.PortDescription != "Access Port" {
		t.Errorf("expected PortDescription Access Port, got %s", res.PortDescription)
	}
}

func TestParseCDP(t *testing.T) {
	packet := make([]byte, 120)
	copy(packet[0:6], []byte{0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC})
	copy(packet[6:12], []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF})
	binary.BigEndian.PutUint16(packet[12:14], 100)
	copy(packet[14:22], []byte{0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00})

	offset := 22
	packet[offset] = 0x02
	packet[offset+1] = 180
	binary.BigEndian.PutUint16(packet[offset+2:offset+4], 0x0000)
	offset += 4

	putCDPTLV := func(tlvType uint16, body []byte) {
		binary.BigEndian.PutUint16(packet[offset:offset+2], tlvType)
		binary.BigEndian.PutUint16(packet[offset+2:offset+4], uint16(len(body)+4))
		offset += 4
		copy(packet[offset:], body)
		offset += len(body)
	}

	putCDPTLV(0x0001, []byte("CISCO-DIST-01"))
	putCDPTLV(0x0003, []byte("FastEthernet0/24"))
	putCDPTLV(0x0006, []byte("WS-C2960X-48FPS-L"))

	vlanBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(vlanBytes, 40)
	putCDPTLV(0x000A, vlanBytes)

	res := ParseCDP(packet[:offset])
	if res == nil {
		t.Fatal("expected non-nil CDP result")
	}
	if res.SwitchName != "CISCO-DIST-01" {
		t.Errorf("expected SwitchName CISCO-DIST-01, got %s", res.SwitchName)
	}
	if res.Port != "FastEthernet0/24" {
		t.Errorf("expected Port FastEthernet0/24, got %s", res.Port)
	}
	if res.Model != "WS-C2960X-48FPS-L" {
		t.Errorf("expected Model WS-C2960X-48FPS-L, got %s", res.Model)
	}
	if res.VLAN != 40 {
		t.Errorf("expected VLAN 40, got %d", res.VLAN)
	}
}

func TestParseHuaweiLLDP(t *testing.T) {
	packet := make([]byte, 200)
	copy(packet[0:6], []byte{0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E})
	copy(packet[6:12], []byte{0x48, 0x46, 0xFB, 0x12, 0x34, 0x56})
	binary.BigEndian.PutUint16(packet[12:14], 0x88CC)

	offset := 14
	putTLV := func(tlvType int, body []byte) {
		hdr := uint16(tlvType<<9) | uint16(len(body)&0x01FF)
		binary.BigEndian.PutUint16(packet[offset:offset+2], hdr)
		offset += 2
		copy(packet[offset:], body)
		offset += len(body)
	}

	// Chassis ID
	putTLV(1, append([]byte{4}, []byte{0x48, 0x46, 0xFB, 0x12, 0x34, 0x56}...))
	// Port ID: Subtype 5 (GigabitEthernet0/0/18)
	putTLV(2, append([]byte{5}, []byte("GigabitEthernet0/0/18")...))
	// No System Name (TLV 5 is omitted to test fallback)
	// System Description with Huawei VRP
	putTLV(6, []byte("Huawei Versatile Routing Platform Software. VRP (R) software, Version 5.170 (S5720-28P-PWR-LI-AC V200R011C10SPC600)"))
	// Management Address (TLV 8)
	// Subtype 1 (IPv4), IP: 10.50.1.254
	putTLV(8, []byte{5, 1, 10, 50, 1, 254, 1, 0, 0, 0, 0})
	// Org Specific (TLV 127) - Port VLAN ID: 150
	putTLV(127, []byte{0x00, 0x80, 0xC2, 1, 0, 150})

	res := ParseLLDP(packet[:offset])
	if res == nil {
		t.Fatal("expected non-nil LLDP result for Huawei frame")
	}
	if res.Port != "GigabitEthernet0/0/18" {
		t.Errorf("expected Port GigabitEthernet0/0/18, got %s", res.Port)
	}
	if res.Model != "Huawei S5720-28P-PWR-LI-AC" {
		t.Errorf("expected Model Huawei S5720-28P-PWR-LI-AC, got %s", res.Model)
	}
	if res.SwitchName != "Huawei S5720-28P-PWR-LI-AC" {
		t.Errorf("expected fallback SwitchName Huawei S5720-28P-PWR-LI-AC, got %s", res.SwitchName)
	}
	if res.SwitchIP != "10.50.1.254" {
		t.Errorf("expected SwitchIP 10.50.1.254, got %s", res.SwitchIP)
	}
	if res.VLAN != 150 {
		t.Errorf("expected VLAN 150, got %d", res.VLAN)
	}
}

func TestParseCDPVoiceVLAN(t *testing.T) {
	packet := make([]byte, 160)
	copy(packet[0:6], []byte{0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC})
	copy(packet[6:12], []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF})
	binary.BigEndian.PutUint16(packet[12:14], 140)
	copy(packet[14:22], []byte{0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00})

	offset := 22
	packet[offset] = 0x02
	packet[offset+1] = 180
	binary.BigEndian.PutUint16(packet[offset+2:offset+4], 0x0000)
	offset += 4

	putCDPTLV := func(tlvType uint16, body []byte) {
		binary.BigEndian.PutUint16(packet[offset:offset+2], tlvType)
		binary.BigEndian.PutUint16(packet[offset+2:offset+4], uint16(len(body)+4))
		offset += 4
		copy(packet[offset:], body)
		offset += len(body)
	}

	putCDPTLV(0x0001, []byte("SW-CISCO-VOIP"))
	putCDPTLV(0x0003, []byte("GigabitEthernet1/0/1"))
	putCDPTLV(0x000A, []byte{0, 20})          // Data VLAN 20
	putCDPTLV(0x000E, []byte{1, 0, 120})      // VoIP VLAN Reply: Appliance 1, VLAN 120

	res := ParseCDP(packet[:offset])
	if res == nil {
		t.Fatal("expected non-nil CDP result")
	}
	if res.VLAN != 20 {
		t.Errorf("expected Data VLAN 20, got %d", res.VLAN)
	}
	if res.VoiceVLAN != 120 {
		t.Errorf("expected Voice VLAN 120, got %d", res.VoiceVLAN)
	}
	if res.VoiceVLANSource != "CDP-VoIP" {
		t.Errorf("expected VoiceVLANSource CDP-VoIP, got %s", res.VoiceVLANSource)
	}
}

func TestParseLLDPMEDVoiceVLAN(t *testing.T) {
	packet := make([]byte, 160)
	copy(packet[0:6], []byte{0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E})
	copy(packet[6:12], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	binary.BigEndian.PutUint16(packet[12:14], 0x88CC)

	offset := 14
	putTLV := func(tlvType int, body []byte) {
		hdr := uint16(tlvType<<9) | uint16(len(body)&0x01FF)
		binary.BigEndian.PutUint16(packet[offset:offset+2], hdr)
		offset += 2
		copy(packet[offset:], body)
		offset += len(body)
	}

	putTLV(1, append([]byte{4}, []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}...))
	putTLV(2, append([]byte{5}, []byte("Gi1/0/24")...))
	putTLV(5, []byte("SW-MED-CORE"))
	// LLDP IEEE PVID (Data VLAN 30)
	putTLV(127, []byte{0x00, 0x80, 0xC2, 1, 0, 30})
	// LLDP-MED Network Policy: OUI 00-12-BB, Subtype 2, App 1 (Voice), Tagged 1 (U=0), VLAN 130, CoS 5, DSCP 46
	// ANSI/TIA-1057 layout: byte 5 = (U<<7)|(T<<6)|(VLAN>>7) = 0x41, byte 6 = ((VLAN&0x7F)<<1)|(CoS>>2) = 0x05, byte 7 = ((CoS&0x03)<<6)|DSCP = 0x6E
	putTLV(127, []byte{0x00, 0x12, 0xBB, 2, 1, 0x41, 0x05, 0x6E})

	res := ParseLLDP(packet[:offset])
	if res == nil {
		t.Fatal("expected non-nil LLDP result")
	}
	if res.VLAN != 30 {
		t.Errorf("expected Data VLAN 30, got %d", res.VLAN)
	}
	if res.VoiceVLAN != 130 {
		t.Errorf("expected Voice VLAN 130, got %d", res.VoiceVLAN)
	}
	if !res.VoiceTagged {
		t.Errorf("expected VoiceTagged true, got false")
	}
	if res.VoiceCoS != 5 {
		t.Errorf("expected VoiceCoS 5, got %d", res.VoiceCoS)
	}
	if res.VoiceVLANSource != "LLDP-MED" {
		t.Errorf("expected VoiceVLANSource LLDP-MED, got %s", res.VoiceVLANSource)
	}
}

func buildLLDPTestPacket(tlvs ...struct {
	t int
	b []byte
}) []byte {
	packet := make([]byte, 512)
	copy(packet[0:6], []byte{0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E})
	copy(packet[6:12], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	binary.BigEndian.PutUint16(packet[12:14], 0x88CC)
	offset := 14
	for _, tlv := range tlvs {
		hdr := uint16(tlv.t<<9) | uint16(len(tlv.b)&0x01FF)
		binary.BigEndian.PutUint16(packet[offset:offset+2], hdr)
		offset += 2
		copy(packet[offset:], tlv.b)
		offset += len(tlv.b)
	}
	return packet[:offset]
}

func TestParseLLDPMEDNetworkPolicyCases(t *testing.T) {
	type tlv struct {
		t int
		b []byte
	}

	t.Run("Voice VLAN 206 Tagged CoS 5 DSCP 46", func(t *testing.T) {
		pkt := buildLLDPTestPacket(
			tlv{1, []byte{4, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55}},
			tlv{2, append([]byte{5}, []byte("Gi1/0/1")...)},
			tlv{5, []byte("SW-VOICE-206")},
			tlv{127, []byte{0x00, 0x12, 0xBB, 2, 1, 0x41, 0x9D, 0x6E}},
		)
		res := ParseLLDP(pkt)
		if res == nil {
			t.Fatal("expected non-nil result")
		}
		if res.VoiceVLAN != 206 || !res.VoiceTagged || res.VoiceCoS != 5 || res.VoiceVLANSource != "LLDP-MED" {
			t.Fatalf("unexpected voice result: VLAN=%d Tagged=%v CoS=%d Source=%s", res.VoiceVLAN, res.VoiceTagged, res.VoiceCoS, res.VoiceVLANSource)
		}
	})

	t.Run("Voice VLAN 210 Tagged CoS 5 DSCP 46", func(t *testing.T) {
		pkt := buildLLDPTestPacket(
			tlv{1, []byte{4, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55}},
			tlv{2, append([]byte{5}, []byte("Gi1/0/2")...)},
			tlv{5, []byte("SW-VOICE-210")},
			tlv{127, []byte{0x00, 0x12, 0xBB, 2, 1, 0x41, 0xA5, 0x6E}},
		)
		res := ParseLLDP(pkt)
		if res == nil {
			t.Fatal("expected non-nil result")
		}
		if res.VoiceVLAN != 210 || !res.VoiceTagged || res.VoiceCoS != 5 || res.VoiceVLANSource != "LLDP-MED" {
			t.Fatalf("unexpected voice result: VLAN=%d Tagged=%v CoS=%d Source=%s", res.VoiceVLAN, res.VoiceTagged, res.VoiceCoS, res.VoiceVLANSource)
		}
	})

	t.Run("Unknown Policy Flag Ignored", func(t *testing.T) {
		pkt := buildLLDPTestPacket(
			tlv{1, []byte{4, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55}},
			tlv{2, append([]byte{5}, []byte("Gi1/0/3")...)},
			tlv{5, []byte("SW-UNKNOWN-POLICY")},
			tlv{127, []byte{0x00, 0x12, 0xBB, 2, 1, 0xC1, 0x9D, 0x6E}},
		)
		res := ParseLLDP(pkt)
		if res == nil {
			t.Fatal("expected non-nil result")
		}
		if res.VoiceVLAN != 0 {
			t.Errorf("expected VoiceVLAN 0 when U=1, got %d", res.VoiceVLAN)
		}
	})

	t.Run("AppType 1 Overrides Softphone and Huawei", func(t *testing.T) {
		pkt := buildLLDPTestPacket(
			tlv{1, []byte{4, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55}},
			tlv{2, append([]byte{5}, []byte("Gi1/0/4")...)},
			tlv{5, []byte("SW-PRECEDENCE")},
			// Huawei fallback with upper bits set (0x80CE -> masked 0x0FFF = 206)
			tlv{127, []byte{0x00, 0xE0, 0xFC, 3, 0x80, 0xCE}},
			// AppType 5 (Softphone Voice) VLAN 210
			tlv{127, []byte{0x00, 0x12, 0xBB, 2, 5, 0x41, 0xA5, 0x6E}},
			// AppType 1 (Voice) VLAN 206 must win
			tlv{127, []byte{0x00, 0x12, 0xBB, 2, 1, 0x41, 0x9D, 0x6E}},
		)
		res := ParseLLDP(pkt)
		if res == nil {
			t.Fatal("expected non-nil result")
		}
		if res.VoiceVLAN != 206 || res.VoiceVLANSource != "LLDP-MED" {
			t.Errorf("expected LLDP-MED VLAN 206, got VLAN=%d Source=%s", res.VoiceVLAN, res.VoiceVLANSource)
		}
	})
}

func TestParseLLDPSystemCapabilitiesPhoneAndSwitch(t *testing.T) {
	type tlv struct {
		t int
		b []byte
	}

	// 0x0024 = Bridge (0x0004) + Telephone (0x0020)
	pktPhone := buildLLDPTestPacket(
		tlv{1, []byte{4, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55}},
		tlv{2, append([]byte{5}, []byte("Port 1")...)},
		tlv{5, []byte("SEP001122334455")},
		tlv{7, []byte{0x00, 0x24, 0x00, 0x24}},
	)
	resPhone := ParseLLDP(pktPhone)
	if resPhone == nil {
		t.Fatal("expected non-nil phone LLDP result")
	}
	if !resPhone.IsPhone || resPhone.NeighborType != "phone" {
		t.Errorf("expected IsPhone=true NeighborType=phone, got IsPhone=%v NeighborType=%q", resPhone.IsPhone, resPhone.NeighborType)
	}

	// 0x0004 = Bridge only (switch)
	pktSwitch := buildLLDPTestPacket(
		tlv{1, []byte{4, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55}},
		tlv{2, append([]byte{5}, []byte("Gi1/0/1")...)},
		tlv{5, []byte("SW-ACCESS-01")},
		tlv{7, []byte{0x00, 0x04, 0x00, 0x04}},
	)
	resSwitch := ParseLLDP(pktSwitch)
	if resSwitch == nil {
		t.Fatal("expected non-nil switch LLDP result")
	}
	if resSwitch.IsPhone || resSwitch.NeighborType != "switch" {
		t.Errorf("expected IsPhone=false NeighborType=switch, got IsPhone=%v NeighborType=%q", resSwitch.IsPhone, resSwitch.NeighborType)
	}
}

func TestParseCDPCapabilitiesPhoneAndIgnore000C(t *testing.T) {
	packet := make([]byte, 200)
	copy(packet[0:6], []byte{0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC})
	copy(packet[6:12], []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF})
	binary.BigEndian.PutUint16(packet[12:14], 180)
	copy(packet[14:22], []byte{0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00})

	offset := 22
	packet[offset] = 0x02
	packet[offset+1] = 180
	binary.BigEndian.PutUint16(packet[offset+2:offset+4], 0x0000)
	offset += 4

	putCDPTLV := func(tlvType uint16, body []byte) {
		binary.BigEndian.PutUint16(packet[offset:offset+2], tlvType)
		binary.BigEndian.PutUint16(packet[offset+2:offset+4], uint16(len(body)+4))
		offset += 4
		copy(packet[offset:], body)
		offset += len(body)
	}

	putCDPTLV(0x0001, []byte("SEP00AABBCCDDEE"))
	putCDPTLV(0x0003, []byte("Port 1"))
	putCDPTLV(0x0004, []byte{0x00, 0x00, 0x00, 0x80}) // Phone capability (bit 7 = 0x0080)
	putCDPTLV(0x000C, []byte{0x00, 0xC8})             // Reserved/unassigned TLV 0x000C must be ignored

	res := ParseCDP(packet[:offset])
	if res == nil {
		t.Fatal("expected non-nil CDP result")
	}
	if !res.IsPhone || res.NeighborType != "phone" {
		t.Errorf("expected IsPhone=true NeighborType=phone, got IsPhone=%v NeighborType=%q", res.IsPhone, res.NeighborType)
	}
	if res.VoiceVLAN != 0 {
		t.Errorf("expected TLV 0x000C to be ignored (VoiceVLAN=0), got %d", res.VoiceVLAN)
	}
}


