package gui

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/RaidenMercury/sre-network-discovery/pkg/engine"
	"github.com/RaidenMercury/sre-network-discovery/pkg/link"
	"github.com/RaidenMercury/sre-network-discovery/pkg/report"
)

//go:embed web/*
var webFS embed.FS

type Server struct {
	mu              sync.Mutex
	inventoryFile   string
	currentInv      *report.Inventory
	runner          *engine.Runner
	lastPing        time.Time
	hasReceivedPing bool
	shutdownFunc    func()
	scanCancel      context.CancelFunc
	isScanning      bool
}

func NewServer(inventoryFile string, shutdownFunc func()) *Server {
	inv, err := report.LoadInventory(inventoryFile)
	if err != nil {
		inv = report.NewInventory()
	}
	return &Server{
		inventoryFile: inventoryFile,
		currentInv:    inv,
		runner:        engine.NewRunner(),
		lastPing:      time.Now(),
		shutdownFunc:  shutdownFunc,
	}
}

func csrfMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Metodo no permitido", http.StatusMethodNotAllowed)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || u.Host == "" {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			hostname := strings.ToLower(u.Hostname())
			isLocal := hostname == "localhost" || hostname == "127.0.0.1"
			matchesHost := r.Host != "" && strings.EqualFold(u.Host, r.Host)
			if !isLocal && !matchesHost {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		next(w, r)
	}
}

func exportViaTempFile(w http.ResponseWriter, pattern, contentType, filename string, saveFn func(string) error) {
	tmpFile, err := os.CreateTemp("", pattern)
	if err != nil {
		http.Error(w, "Error creando archivo temporal", http.StatusInternalServerError)
		return
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	defer os.Remove(tmpPath)

	if err := saveFn(tmpPath); err != nil {
		http.Error(w, "Error generando reporte", http.StatusInternalServerError)
		return
	}
	data, err := os.ReadFile(tmpPath)
	if err != nil {
		http.Error(w, "Error leyendo reporte generado", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Disposition", "attachment; filename="+filename)
	w.Header().Set("Content-Type", contentType)
	_, _ = w.Write(data)
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if path == "/favicon.ico" {
			data, err := webFS.ReadFile("web/favicon.ico")
			if err == nil {
				w.Header().Set("Content-Type", "image/x-icon")
				w.Write(data)
				return
			}
		} else if path == "/logo.png" {
			data, err := webFS.ReadFile("web/logo.png")
			if err == nil {
				w.Header().Set("Content-Type", "image/png")
				w.Write(data)
				return
			}
		}

		data, err := webFS.ReadFile("web/index.html")
		if err != nil {
			http.Error(w, "Error cargando interfaz web", 500)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(data)
	})

	mux.HandleFunc("/api/adapters", func(w http.ResponseWriter, r *http.Request) {
		adapters, err := link.GetEligibleAdapters()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(adapters)
	})

	mux.HandleFunc("/api/carrier", func(w http.ResponseWriter, r *http.Request) {
		adapter := r.URL.Query().Get("adapter")
		isUp, resolved := link.CheckCarrier(adapter)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"adapter": resolved,
			"is_up":   isUp,
		})
	})

	mux.HandleFunc("/api/validate", func(w http.ResponseWriter, r *http.Request) {
		adapter := r.URL.Query().Get("adapter")
		remote := r.URL.Query().Get("remote")
		val := link.ValidateLink(adapter, remote)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(val)
	})

	mux.HandleFunc("/api/inventory", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(s.currentInv)
	})

	mux.HandleFunc("/api/scan", csrfMiddleware(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

		s.mu.Lock()
		if s.isScanning {
			s.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]string{"error": "Ya hay un escaneo en curso"})
			return
		}
		scanCtx, cancel := context.WithCancel(context.Background())
		s.scanCancel = cancel
		s.isScanning = true
		s.mu.Unlock()

		defer func() {
			s.mu.Lock()
			s.isScanning = false
			s.scanCancel = nil
			s.mu.Unlock()
		}()

		var req struct {
			Adapter  string `json:"adapter"`
			Duration int    `json:"duration"`
			Append   bool   `json:"append"`
			Remote   string `json:"remote"`
			Tag      string `json:"tag"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "JSON invalido", 400)
			return
		}

		cfg := engine.Config{
			AdapterName:       req.Adapter,
			Duration:          time.Duration(req.Duration) * time.Second,
			ValidateLinkFirst: true,
			AppendMode:        req.Append,
			OutputPath:        s.inventoryFile,
			ExportMarkdown:    true,
			ExportCSV:         true,
			RemoteURL:         req.Remote,
			Tag:               req.Tag,
		}

		inv, err := s.runner.RunOnce(scanCtx, cfg)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}

		s.mu.Lock()
		s.currentInv = inv
		s.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(inv)
	}))

	mux.HandleFunc("/api/stop", csrfMiddleware(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		if s.scanCancel != nil {
			s.scanCancel()
			s.scanCancel = nil
		}
		s.isScanning = false
		s.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "stopped"})
	}))

	mux.HandleFunc("/api/clear", csrfMiddleware(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.currentInv = report.NewInventory()
		_ = s.currentInv.SaveJSON(s.inventoryFile)
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	}))

	mux.HandleFunc("/api/export", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()

		format := r.URL.Query().Get("format")
		switch format {
		case "md":
			exportViaTempFile(w, "sre-export-*.md", "text/markdown; charset=utf-8", "sre_inventory.md", s.currentInv.SaveMarkdown)
		case "csv":
			exportViaTempFile(w, "sre-export-*.csv", "text/csv; charset=utf-8", "sre_inventory.csv", s.currentInv.SaveCSV)
		default:
			w.Header().Set("Content-Disposition", "attachment; filename=sre_inventory.json")
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(s.currentInv)
		}
	})

	mux.HandleFunc("/api/ping", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.lastPing = time.Now()
		s.hasReceivedPing = true
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"pong":true}`))
	})

	mux.HandleFunc("/api/shutdown", csrfMiddleware(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
		go func() {
			time.Sleep(200 * time.Millisecond)
			if s.shutdownFunc != nil {
				s.shutdownFunc()
			}
		}()
	}))

	return mux
}

func Launch(ctx context.Context, inventoryFile string, host string, port int, openWindow bool) error {
	if host == "" {
		host = "0.0.0.0"
	}
	listener, err := net.Listen("tcp", fmt.Sprintf("%s:%d", host, port))
	if err != nil {
		return fmt.Errorf("no se pudo abrir puerto local: %w", err)
	}
	actualPort := listener.Addr().(*net.TCPAddr).Port
	url := fmt.Sprintf("http://localhost:%d", actualPort)

	serverCtx, serverCancel := context.WithCancel(ctx)
	defer serverCancel()

	srv := NewServer(inventoryFile, serverCancel)
	httpServer := &http.Server{
		Handler:           srv.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		<-serverCtx.Done()
		_ = httpServer.Shutdown(context.Background())
		time.Sleep(100 * time.Millisecond)
		os.Exit(0)
	}()

	// Watchdog: Si tras recibir el primer ping, pasan más de 6 segundos sin señales de vida
	// (ej. el usuario cerró la ventana del navegador), cerrar el proceso Go de inmediato.
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-serverCtx.Done():
				return
			case <-ticker.C:
				srv.mu.Lock()
				active := srv.hasReceivedPing
				last := srv.lastPing
				srv.mu.Unlock()

				if active && time.Since(last) > 6*time.Second {
					serverCancel()
					return
				}
			}
		}
	}()

	if openWindow {
		go func() {
			time.Sleep(300 * time.Millisecond)
			openAppWindow(url)
		}()
	}

	fmt.Printf("[+] Interfaz Gráfica activa en: %s\n", url)
	if host != "127.0.0.1" && host != "localhost" && host != "" {
		fmt.Printf("    Escuchando en red (%s:%d)\n", host, actualPort)
	}
	if err := httpServer.Serve(listener); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func openAppWindow(url string) {
	if runtime.GOOS == "windows" {
		localApp := os.Getenv("LOCALAPPDATA")
		progFiles := os.Getenv("ProgramFiles")
		progFilesX86 := os.Getenv("ProgramFiles(x86)")

		candidates := []string{
			progFilesX86 + `\Microsoft\Edge\Application\msedge.exe`,
			progFiles + `\Microsoft\Edge\Application\msedge.exe`,
			localApp + `\Microsoft\Edge\Application\msedge.exe`,
			progFiles + `\Google\Chrome\Application\chrome.exe`,
			progFilesX86 + `\Google\Chrome\Application\chrome.exe`,
			localApp + `\Google\Chrome\Application\chrome.exe`,
			`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files\Google\Chrome\Application\chrome.exe`,
			`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
		}
		for _, p := range candidates {
			if p != "" {
				if _, err := os.Stat(p); err == nil {
					cmd := exec.Command(p, fmt.Sprintf("--app=%s", url), "--window-size=1120,780")
					if err := cmd.Start(); err == nil {
						return
					}
				}
			}
		}
		// Fallback estándar en Windows: abrir en navegador predeterminado de manera silenciosa
		cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
		if err := cmd.Start(); err == nil {
			return
		}
	} else if runtime.GOOS == "linux" {
		for _, b := range []string{"google-chrome", "chromium", "brave-browser", "xdg-open"} {
			args := []string{url}
			if strings.Contains(b, "chrome") || strings.Contains(b, "chromium") {
				args = []string{fmt.Sprintf("--app=%s", url), "--window-size=1120,780"}
			}
			cmd := exec.Command(b, args...)
			if err := cmd.Start(); err == nil {
				return
			}
		}
	} else {
		_ = exec.Command("open", url).Start()
	}
}
