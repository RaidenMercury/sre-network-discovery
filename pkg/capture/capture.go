package capture

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/RaidenMercury/sre-network-discovery/pkg/protocol"
)

type PacketCapture interface {
	Capture(ctx context.Context, adapterName string, duration time.Duration) ([]protocol.DiscoveryResult, error)
}

type WindowsETWCapture struct{}

func NewCaptureEngine() PacketCapture {
	return &WindowsETWCapture{}
}

func (e *WindowsETWCapture) Capture(ctx context.Context, adapterName string, duration time.Duration) ([]protocol.DiscoveryResult, error) {
	if runtime.GOOS != "windows" {
		return nil, fmt.Errorf("la captura de tramas CDP/LLDP por ETW requiere el sistema operativo Windows")
	}

	if _, err := exec.LookPath("pktmon"); err == nil {
		results, err := e.captureWithPktmon(ctx, duration)
		if err == nil {
			return results, nil
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("escaneo detenido por el usuario")
		}
	}

	return e.captureWithETW(ctx, adapterName, duration)
}

func runPktmon(args ...string) (string, error) {
	cmd := exec.Command("pktmon", args...)
	cmd.SysProcAttr = sysProcAttrHidden()
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return string(out), fmt.Errorf("pktmon %s: %s", strings.Join(args, " "), msg)
	}
	return string(out), nil
}

func (e *WindowsETWCapture) captureWithPktmon(ctx context.Context, duration time.Duration) ([]protocol.DiscoveryResult, error) {
	if ctx.Err() != nil {
		return nil, fmt.Errorf("escaneo detenido por el usuario")
	}

	seconds := int(duration.Seconds())
	if seconds <= 0 {
		seconds = 65
	}

	tmpDir, err := os.MkdirTemp("", "sre-pktmon-*")
	if err != nil {
		return nil, fmt.Errorf("error creando directorio temporal pktmon: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	etlPath := filepath.Join(tmpDir, "capture.etl")
	pcapPath := filepath.Join(tmpDir, "capture.pcapng")

	// Best-effort cleanup of any stale pktmon session or filters before starting.
	_, _ = runPktmon("stop")
	_, _ = runPktmon("filter", "remove")
	defer func() {
		_, _ = runPktmon("stop")
		_, _ = runPktmon("filter", "remove")
	}()

	filters := [][]string{
		{"filter", "add", "LLDP-Ether", "-d", "0x88cc"},
		{"filter", "add", "LLDP-Bridge", "-m", "01-80-C2-00-00-0E"},
		{"filter", "add", "LLDP-NonTPMR", "-m", "01-80-C2-00-00-03"},
		{"filter", "add", "LLDP-Cust", "-m", "01-80-C2-00-00-00"},
		{"filter", "add", "CDP-MC", "-m", "01-00-0C-CC-CC-CC"},
	}
	for _, args := range filters {
		if _, err := runPktmon(args...); err != nil {
			return nil, err
		}
	}

	if _, err := runPktmon("start", "--capture", "--pkt-size", "0", "--comp", "nics", "--file-name", etlPath); err != nil {
		if _, errRetry := runPktmon("start", "--capture", "--pkt-size", "0", "--file-name", etlPath); errRetry != nil {
			return nil, errRetry
		}
	}

	timer := time.NewTimer(time.Duration(seconds) * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("escaneo detenido por el usuario")
	case <-timer.C:
	}

	if _, err := runPktmon("stop"); err != nil {
		return nil, err
	}

	if _, err := runPktmon("etl2pcap", etlPath, "--out", pcapPath); err != nil {
		return nil, err
	}

	data, err := os.ReadFile(pcapPath)
	if err != nil {
		return nil, fmt.Errorf("error leyendo archivo pcapng de pktmon: %w", err)
	}

	frames, err := ExtractFramesFromPcapNG(data)
	if err != nil {
		return nil, err
	}

	return ParseRawFrames(frames), nil
}

func (e *WindowsETWCapture) captureWithETW(ctx context.Context, adapterName string, duration time.Duration) ([]protocol.DiscoveryResult, error) {
	seconds := int(duration.Seconds())
	if seconds <= 0 {
		seconds = 65
	}

	cleanAdapter := strings.ReplaceAll(adapterName, "'", "''")

	script := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$sn = "SREDiscovery-" + ([guid]::NewGuid().ToString('N').Substring(0,8))
$etl = Join-Path $env:TEMP ($sn + ".etl")
$started = $false

try {
    # 1. Limpieza rigurosa de sesiones colgadas previas propias de SRE Discovery
    Get-NetEventSession -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'SREDiscovery-*' } | ForEach-Object {
        if ($_.SessionStatus -eq 'Running') {
            Stop-NetEventSession -Name $_.Name -ErrorAction SilentlyContinue | Out-Null
        }
        Remove-NetEventSession -Name $_.Name -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
    }

    # 2. Inicializar nueva sesion ETW
    New-NetEventSession -Name $sn -LocalFilePath $etl -CaptureMode SaveToFile -ErrorAction Stop | Out-Null

    # 3. Proveedor con filtros de multicast CDP y LLDP (soporte fisico, switch virtual Hyper-V/WSL y telefonos IP)
    $llAddrs = @('01-80-C2-00-00-0E','01-80-C2-00-00-03','01-80-C2-00-00-00','01-80-C2-00-00-02','01-00-0C-CC-CC-CC','01-00-0C-CC-CC-CD')
    try {
        Add-NetEventPacketCaptureProvider -SessionName $sn -CaptureType BothPhysicalAndSwitch -TruncationLength 0 -LinkLayerAddress $llAddrs -ErrorAction Stop | Out-Null
    } catch {
        Add-NetEventPacketCaptureProvider -SessionName $sn -CaptureType Physical -TruncationLength 0 -LinkLayerAddress $llAddrs -ErrorAction Stop | Out-Null
    }

    # 4. Seleccion y vinculacion robusta de interfaces (soporta dongles USB-C, docking y Ethernet)
    $targetAdapters = @()
    if ('%s') {
        $targetAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { 
            $_.Name -eq '%s' -or $_.InterfaceAlias -eq '%s' -or $_.InterfaceDescription -like '*%s*' 
        })
    }
    if ($targetAdapters.Count -eq 0) {
        $targetAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { 
            $_.Status -eq 'Up' -and $_.InterfaceType -notin @(23, 24) 
        })
    }
    if ($targetAdapters.Count -eq 0) {
        $targetAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { 
            $_.InterfaceType -notin @(23, 24) 
        })
    }

    foreach ($ad in $targetAdapters) {
        try {
            Add-NetEventNetworkAdapter -Name $ad.Name -PromiscuousMode $true -ErrorAction Stop | Out-Null
        } catch {
            Add-NetEventNetworkAdapter -Name $ad.Name -PromiscuousMode $false -ErrorAction SilentlyContinue | Out-Null
        }
    }

    Start-NetEventSession -Name $sn -ErrorAction Stop | Out-Null
    $started = $true

    # 5. Espera con margen para superar Spanning Tree y ciclo de broadcast
    Start-Sleep -Seconds %d

    Stop-NetEventSession -Name $sn -ErrorAction SilentlyContinue | Out-Null
    $started = $false

    # 6. Extraccion de eventos de fragmento de red
    $events = @()
    if (Test-Path -LiteralPath $etl) {
        $events = @(Get-WinEvent -Path $etl -Oldest -FilterXPath "*[System[EventID=1001]]" -ErrorAction SilentlyContinue)
    }
    $xq = [string[]]@("Event/EventData/Data[@Name='Fragment']")
    $sel = [Diagnostics.Eventing.Reader.EventLogPropertySelector]::new($xq)
    foreach ($ev in $events) {
        $v = $ev.GetPropertyValues($sel)
        if ($v.Count -ge 1 -and $v[0]) {
            $bytes = [byte[]]$v[0]
            if ($bytes.Length -ge 14) {
                [BitConverter]::ToString($bytes) -replace '-'
            }
        }
    }
} finally {
    if ($started) { Stop-NetEventSession -Name $sn -ErrorAction SilentlyContinue | Out-Null }
    Remove-NetEventSession -Name $sn -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
    if (Test-Path -LiteralPath $etl) { Remove-Item -LiteralPath $etl -Force -ErrorAction SilentlyContinue }
}
`, cleanAdapter, cleanAdapter, cleanAdapter, cleanAdapter, seconds)

	cmd := exec.CommandContext(ctx, "powershell", "-WindowStyle", "Hidden", "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.SysProcAttr = sysProcAttrHidden()
	var outBuf bytes.Buffer
	var errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	err := cmd.Run()
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("escaneo detenido por el usuario")
		}
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("fallo en sesion ETW: %s", msg)
	}

	lines := strings.Split(outBuf.String(), "\n")
	var frames [][]byte

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if len(line) < 28 {
			continue
		}
		raw, err := hex.DecodeString(line)
		if err != nil {
			continue
		}
		frames = append(frames, raw)
	}

	return ParseRawFrames(frames), nil
}
