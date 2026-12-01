package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/RaidenMercury/sre-network-discovery/pkg/protocol"
)

type DeviceEntry struct {
	ID                string    `json:"id"`
	SwitchName        string    `json:"switch_name"`
	SwitchIP          string    `json:"switch_ip"`
	Port              string    `json:"port"`
	PortDescription   string    `json:"port_description"`
	VLAN              int       `json:"vlan"`
	VoiceVLAN         int       `json:"voice_vlan,omitempty"`
	VoiceVLANSource   string    `json:"voice_vlan_source,omitempty"`
	VoiceTagged       bool      `json:"voice_tagged,omitempty"`
	VoiceCoS          int       `json:"voice_cos,omitempty"`
	Verdict           string    `json:"verdict"`
	VerdictReason     string    `json:"verdict_reason"`
	Tag               string    `json:"tag,omitempty"`
	Model             string    `json:"model"`
	Protocol          string    `json:"protocol"`
	ChassisID         string    `json:"chassis_id"`
	SystemDescription string    `json:"system_description"`
	NeighborType      string    `json:"neighbor_type,omitempty"`
	IsPhone           bool      `json:"is_phone,omitempty"`
	LocalAdapter      string    `json:"local_adapter"`
	LocalMAC          string    `json:"local_mac"`
	FirstSeen         time.Time `json:"first_seen"`
	LastSeen          time.Time `json:"last_seen"`
	TimesSeen         int       `json:"times_seen"`
}

func (dev *DeviceEntry) CalculateVerdict() {
	if dev.IsPhone {
		dev.Verdict = "WARN"
		dev.VerdictReason = "Teléfono IP detectado — bloquea LLDP del switch. Conecte directo a la roseta/uplink"
		return
	}
	if dev.Port == "" && dev.SwitchName == "" {
		dev.Verdict = "FAIL"
		dev.VerdictReason = "Sin identificación de switch ni puerto"
		return
	}
	if dev.VLAN == 0 {
		dev.Verdict = "WARN"
		dev.VerdictReason = "VLAN de datos nativa o no anunciada"
	} else if dev.VoiceVLAN == 0 {
		dev.Verdict = "PASS"
		dev.VerdictReason = fmt.Sprintf("Punto de datos operativo (Datos: VLAN %d)", dev.VLAN)
	} else {
		dev.Verdict = "PASS"
		dev.VerdictReason = fmt.Sprintf("Operativo completo (Datos: VLAN %d | Voz: VLAN %d)", dev.VLAN, dev.VoiceVLAN)
	}
}

type Inventory struct {
	GeneratedAt time.Time     `json:"generated_at"`
	TotalScans  int           `json:"total_scans"`
	Devices     []DeviceEntry `json:"devices"`
}

func NewInventory() *Inventory {
	return &Inventory{
		GeneratedAt: time.Now(),
		Devices:     make([]DeviceEntry, 0),
	}
}

func normalizePort(p string) string {
	s := strings.ToLower(strings.TrimSpace(p))
	s = strings.ReplaceAll(s, "gigabitethernet", "ge")
	s = strings.ReplaceAll(s, "fastethernet", "fe")
	s = strings.ReplaceAll(s, "tengigabitethernet", "te")
	s = strings.ReplaceAll(s, "twentyfivegigabitethernet", "25ge")
	s = strings.ReplaceAll(s, "hundredgigabitethernet", "100ge")
	s = strings.ReplaceAll(s, "fortygigabitethernet", "40ge")
	s = strings.ReplaceAll(s, "gi", "ge")
	s = strings.ReplaceAll(s, "fa", "fe")
	s = strings.ReplaceAll(s, "eth", "e")
	return s
}

func isSameDevice(dev *DeviceEntry, d *protocol.DiscoveryResult, adapter string) bool {
	if adapter != "" && dev.LocalAdapter != "" && !strings.EqualFold(dev.LocalAdapter, adapter) {
		return false
	}

	normDevPort := normalizePort(dev.Port)
	normDPort := normalizePort(d.Port)

	// 1. Mismo puerto normalizado
	if normDevPort != "" && normDPort != "" && normDevPort == normDPort {
		if dev.SwitchName != "" && d.SwitchName != "" && strings.EqualFold(dev.SwitchName, d.SwitchName) {
			return true
		}
		if dev.SwitchIP != "" && d.SwitchIP != "" && dev.SwitchIP == d.SwitchIP {
			return true
		}
		if dev.ChassisID != "" && d.ChassisID != "" && strings.EqualFold(dev.ChassisID, d.ChassisID) {
			return true
		}
		if adapter != "" && dev.LocalAdapter != "" && strings.EqualFold(dev.LocalAdapter, adapter) {
			return true
		}
	}

	// 2. Mismo nombre de switch y coincidencia de puerto
	if dev.SwitchName != "" && d.SwitchName != "" && strings.EqualFold(dev.SwitchName, d.SwitchName) {
		if normDevPort == normDPort || dev.Port == d.Port {
			return true
		}
	}

	// 3. Mismo ChassisID
	if dev.ChassisID != "" && d.ChassisID != "" && strings.EqualFold(dev.ChassisID, d.ChassisID) {
		if normDevPort == normDPort {
			return true
		}
	}

	return false
}

func deviceKey(d *protocol.DiscoveryResult) string {
	name := strings.TrimSpace(strings.ToUpper(d.SwitchName))
	port := strings.TrimSpace(strings.ToLower(d.Port))
	if name != "" && port != "" {
		return fmt.Sprintf("%s/%s", name, port)
	}
	chassis := strings.TrimSpace(strings.ToUpper(d.ChassisID))
	if chassis != "" && port != "" {
		return fmt.Sprintf("%s/%s", chassis, port)
	}
	if d.SwitchIP != "" {
		return fmt.Sprintf("%s/%s", d.SwitchIP, port)
	}
	return fmt.Sprintf("%s/%s", d.SourceMAC, port)
}

func (inv *Inventory) MergeDevice(d protocol.DiscoveryResult, adapter, mac string) {
	key := deviceKey(&d)
	now := time.Now()

	for i := range inv.Devices {
		dev := &inv.Devices[i]
		if dev.ID == key || isSameDevice(dev, &d, adapter) {
			dev.LastSeen = now
			dev.TimesSeen++

			// Unificar protocolos (CDP + LLDP)
			if dev.Protocol != d.Protocol && !strings.Contains(dev.Protocol, d.Protocol) {
				dev.Protocol = dev.Protocol + " + " + d.Protocol
			}

			// Conservar el mejor nombre de switch
			if dev.SwitchName == "" || strings.HasPrefix(dev.SwitchName, "Switch (") {
				if d.SwitchName != "" {
					dev.SwitchName = d.SwitchName
				}
			}

			if dev.SwitchIP == "" && d.SwitchIP != "" {
				dev.SwitchIP = d.SwitchIP
			}
			if d.VLAN != 0 {
				dev.VLAN = d.VLAN
			}
			if dev.Model == "" && d.Model != "" {
				dev.Model = d.Model
			}
			if dev.VoiceVLAN == 0 && d.VoiceVLAN != 0 {
				dev.VoiceVLAN = d.VoiceVLAN
				dev.VoiceVLANSource = d.VoiceVLANSource
				dev.VoiceTagged = d.VoiceTagged
				dev.VoiceCoS = d.VoiceCoS
			}
			// Preferir nombre de puerto más descriptivo
			if len(d.Port) > len(dev.Port) {
				dev.Port = d.Port
			}
			if dev.PortDescription == "" && d.PortDescription != "" {
				dev.PortDescription = d.PortDescription
			}
			if dev.SystemDescription == "" && d.SystemDescription != "" {
				dev.SystemDescription = d.SystemDescription
			}
			if dev.ChassisID == "" && d.ChassisID != "" {
				dev.ChassisID = d.ChassisID
			}
			if dev.NeighborType == "" && d.NeighborType != "" {
				dev.NeighborType = d.NeighborType
			}
			if d.IsPhone {
				dev.IsPhone = true
				dev.NeighborType = "phone"
			}
			if dev.LocalAdapter == "" {
				dev.LocalAdapter = adapter
			}
			if dev.LocalMAC == "" {
				dev.LocalMAC = mac
			}
			dev.CalculateVerdict()
			return
		}
	}

	newDev := DeviceEntry{
		ID:                key,
		SwitchName:        d.SwitchName,
		SwitchIP:          d.SwitchIP,
		Port:              d.Port,
		PortDescription:   d.PortDescription,
		VLAN:              d.VLAN,
		VoiceVLAN:         d.VoiceVLAN,
		VoiceVLANSource:   d.VoiceVLANSource,
		VoiceTagged:       d.VoiceTagged,
		VoiceCoS:          d.VoiceCoS,
		Model:             d.Model,
		Protocol:          d.Protocol,
		ChassisID:         d.ChassisID,
		SystemDescription: d.SystemDescription,
		NeighborType:      d.NeighborType,
		IsPhone:           d.IsPhone,
		LocalAdapter:      adapter,
		LocalMAC:          mac,
		FirstSeen:         now,
		LastSeen:          now,
		TimesSeen:         1,
	}
	newDev.CalculateVerdict()
	inv.Devices = append(inv.Devices, newDev)
}

func (inv *Inventory) MergeResults(results []protocol.DiscoveryResult, adapter, mac string) {
	inv.TotalScans++
	inv.GeneratedAt = time.Now()
	for _, res := range results {
		inv.MergeDevice(res, adapter, mac)
	}
	sort.Slice(inv.Devices, func(i, j int) bool {
		if inv.Devices[i].SwitchName == inv.Devices[j].SwitchName {
			return inv.Devices[i].Port < inv.Devices[j].Port
		}
		return inv.Devices[i].SwitchName < inv.Devices[j].SwitchName
	})
}

func LoadInventory(path string) (*Inventory, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return NewInventory(), nil
		}
		return nil, err
	}
	var inv Inventory
	if err := json.Unmarshal(data, &inv); err != nil {
		return nil, err
	}
	return &inv, nil
}

func (inv *Inventory) SaveJSON(path string) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0755)
	}
	data, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

func (inv *Inventory) SaveMarkdown(path string) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0755)
	}

	var sb strings.Builder
	sb.WriteString("# Reporte de Descubrimiento de Red (SRE)\n\n")
	sb.WriteString(fmt.Sprintf("**Fecha del reporte:** %s  \n", inv.GeneratedAt.Format("2006-01-02 15:04:05")))
	sb.WriteString(fmt.Sprintf("**Total escaneos acumulados:** %d  \n", inv.TotalScans))
	sb.WriteString(fmt.Sprintf("**Total puntos de red descubiertos:** %d  \n\n", len(inv.Devices)))
	sb.WriteString("---\n\n")

	if len(inv.Devices) == 0 {
		sb.WriteString("*(No se registraron dispositivos ni puntos de red en este reporte)*\n")
	}

	for i, d := range inv.Devices {
		vlanStr := "VLAN Nativa / No anunciada"
		if d.VLAN != 0 {
			vlanStr = fmt.Sprintf("VLAN %d", d.VLAN)
		}
		voiceStr := "Sin VLAN de voz"
		if d.VoiceVLAN != 0 {
			taggedStr := "Untagged"
			if d.VoiceTagged {
				taggedStr = "Tagged 802.1Q"
			}
			voiceStr = fmt.Sprintf("VLAN %d (%s, %s)", d.VoiceVLAN, d.VoiceVLANSource, taggedStr)
		}
		ipStr := d.SwitchIP
		if ipStr == "" {
			ipStr = "No anunciada"
		}
		modelStr := d.Model
		if modelStr == "" {
			if d.SystemDescription != "" {
				modelStr = d.SystemDescription
			} else {
				modelStr = "-"
			}
		}
		adapterStr := d.LocalAdapter
		if adapterStr == "" {
			adapterStr = "-"
		}
		portStr := d.Port
		if portStr == "" {
			if d.PortDescription != "" {
				portStr = d.PortDescription
			} else {
				portStr = "-"
			}
		}

		tagStr := ""
		if d.Tag != "" {
			tagStr = fmt.Sprintf(" - Etiqueta / Toma: %s\n", d.Tag)
		}

		sb.WriteString(fmt.Sprintf("Punto de red n°%d [%s]:\n", i+1, d.Verdict))
		sb.WriteString(fmt.Sprintf(" - Veredicto: %s (%s)\n", d.Verdict, d.VerdictReason))
		if d.NeighborType != "" {
			sb.WriteString(fmt.Sprintf(" - Tipo de vecino: %s\n", d.NeighborType))
		}
		if d.IsPhone {
			sb.WriteString(" - ADVERTENCIA VOIP: Teléfono IP detectado — bloquea LLDP del switch. Conecte directo a la roseta/uplink\n")
		}
		sb.WriteString(fmt.Sprintf(" - Adaptador local: %s\n", adapterStr))
		sb.WriteString(tagStr)
		sb.WriteString(fmt.Sprintf(" - Switch Name: %s\n", d.SwitchName))
		sb.WriteString(fmt.Sprintf(" - IP Gestion: %s\n", ipStr))
		sb.WriteString(fmt.Sprintf(" - Puerto Switch: %s\n", portStr))
		sb.WriteString(fmt.Sprintf(" - VLAN Datos: %s\n", vlanStr))
		sb.WriteString(fmt.Sprintf(" - VLAN Voz (VoIP): %s\n", voiceStr))
		sb.WriteString(fmt.Sprintf(" - Modelo: %s\n", modelStr))
		sb.WriteString(fmt.Sprintf(" - Protocolo: %s\n", d.Protocol))
		sb.WriteString(fmt.Sprintf(" - Detecciones: %d\n", d.TimesSeen))
		sb.WriteString(fmt.Sprintf(" - Ultima Vez: %s\n\n", d.LastSeen.Format("15:04:05")))
	}

	return os.WriteFile(path, []byte(sb.String()), 0644)
}

func (inv *Inventory) SaveCSV(path string) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0755)
	}

	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()

	w := csv.NewWriter(file)
	defer w.Flush()

	header := []string{
		"SwitchName", "SwitchIP", "Port", "PortDescription", "VLAN", "VoiceVLAN",
		"Verdict", "NeighborType", "IsPhone", "Tag", "Model", "Protocol", "ChassisID", "LocalAdapter", "LocalMAC",
		"TimesSeen", "FirstSeen", "LastSeen",
	}
	if err := w.Write(header); err != nil {
		return err
	}

	for _, d := range inv.Devices {
		row := []string{
			d.SwitchName,
			d.SwitchIP,
			d.Port,
			d.PortDescription,
			strconv.Itoa(d.VLAN),
			strconv.Itoa(d.VoiceVLAN),
			d.Verdict,
			d.NeighborType,
			strconv.FormatBool(d.IsPhone),
			d.Tag,
			d.Model,
			d.Protocol,
			d.ChassisID,
			d.LocalAdapter,
			d.LocalMAC,
			strconv.Itoa(d.TimesSeen),
			d.FirstSeen.Format(time.RFC3339),
			d.LastSeen.Format(time.RFC3339),
		}
		if err := w.Write(row); err != nil {
			return err
		}
	}
	return nil
}

