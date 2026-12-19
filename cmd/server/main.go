package main

import (
	"log"
	"net/http"
	"os"

	"github.com/villatux/share-contact/internal/config"
	"github.com/villatux/share-contact/internal/handlers"
	"github.com/villatux/share-contact/internal/store"
	"github.com/villatux/share-contact/internal/trust"
)

func main() {
	log.Println("=== Contact Share Server Starting ===")

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("[FATAL] Failed to load config: %v", err)
	}
	log.Printf("[CONFIG] Loaded: BASE_URL=%s, PORT=%s, DATA_DIR=%s", cfg.BaseURL, cfg.Port, cfg.DataDir)
	log.Printf("[CONFIG] Contact: %s <%s>", cfg.Contact.Name, cfg.Contact.Email)

	db, err := store.NewDB(cfg.DataDir)
	if err != nil {
		log.Fatalf("[FATAL] Failed to initialize database: %v", err)
	}
	log.Printf("[DB] Connected to database at %s/app.db", cfg.DataDir)
	defer db.Close()

	if err := db.Migrate(); err != nil {
		log.Fatalf("[FATAL] Failed to migrate database: %v", err)
	}
	log.Println("[DB] Database schema initialized")

	h := handlers.NewHandler(cfg, db)
	log.Println("[HANDLERS] Handler initialized")

	// Routes with logging middleware
	mux := http.NewServeMux()

	// TrustHandshake is the default owner experience in the enhanced fork.
	// TRUST_ENABLE=0 restores the original entry route without migrating data.
	trustEnabled := os.Getenv("TRUST_ENABLE") != "0"
	membersEnabled := trustEnabled && os.Getenv("TRUST_MEMBERS_ENABLE") == "1"
	var memberEntry http.HandlerFunc
	if trustEnabled {
		trustDB, err := trust.Open(cfg.DataDir)
		if err != nil {
			log.Fatalf("[TRUST] Failed to open database: %v", err)
		}
		defer trustDB.Close()
		base := os.Getenv("TRUST_BASE_URL")
		if base == "" {
			base = cfg.BaseURL
		}
		workspace, err := trust.NewServer(trustDB, cfg.AdminPassword, base)
		if err != nil {
			log.Fatalf("[TRUST] Invalid workspace configuration: %v", err)
		}
		mailer, err := trust.MailerFromEnv()
		if err != nil { log.Fatalf("[TRUST] Mail verification configuration is invalid: %v", err) }
		workspace.SetVerificationMailer(mailer)
		if membersEnabled { workspace.EnableMembers(); memberEntry = workspace.MemberEntry }
		workspace.Register(mux)
		log.Println("[TRUST] Workspace available at /trust")
	}

	registerShareEntryRoutes(mux, loggingMiddleware("legacy share form", h.ShareForm), trustEnabled, memberEntry)
	mux.HandleFunc("POST /share", loggingMiddleware("POST /share", h.ShareCreate))
	mux.HandleFunc("GET /c/{token}", loggingMiddleware("GET /c/{token}", h.CardPage))
	mux.HandleFunc("GET /c/{token}/vcf", loggingMiddleware("GET /c/{token}/vcf", h.DownloadVCard))
	mux.HandleFunc("GET /admin", loggingMiddleware("GET /admin", h.AdminDashboard))
	mux.HandleFunc("POST /admin/tokens/{id}/revoke", loggingMiddleware("POST /admin/tokens/{id}/revoke", h.RevokeToken))
	mux.HandleFunc("POST /admin/tokens/{id}/delete", loggingMiddleware("POST /admin/tokens/{id}/delete", h.DeleteToken))
	mux.HandleFunc("GET /admin/tokens/{id}/scans", loggingMiddleware("GET /admin/tokens/{id}/scans", h.GetScanDetails))
	mux.HandleFunc("POST /admin/tokens/{id}/scan-event", loggingMiddleware("POST /admin/tokens/{id}/scan-event", h.LogScanEvent))
	// RFID: fixed sticker URLs, tag management, and handouts
	mux.HandleFunc("GET /t/{tag}", loggingMiddleware("GET /t/{tag}", h.RFIDCardPage))
	mux.HandleFunc("GET /t/{tag}/vcf", loggingMiddleware("GET /t/{tag}/vcf", h.RFIDSaveVCard))
	if memberEntry != nil {
        mux.HandleFunc("GET /rfid", memberEntry)
    } else {
        mux.HandleFunc("GET /rfid", loggingMiddleware("GET /rfid", h.RFIDAdminPage))
    }
	mux.HandleFunc("POST /admin/tags", loggingMiddleware("POST /admin/tags", h.CreateTag))
	mux.HandleFunc("POST /admin/tags/{tag}/handouts", loggingMiddleware("POST /admin/tags/{tag}/handouts", h.CreateHandout))
	mux.HandleFunc("POST /admin/tags/{tag}/deactivate", loggingMiddleware("POST /admin/tags/{tag}/deactivate", h.DeactivateTag))
	mux.HandleFunc("POST /admin/tokens/{id}/edit", loggingMiddleware("POST /admin/tokens/{id}/edit", h.EditToken))
	mux.HandleFunc("GET /healthz", loggingMiddleware("GET /healthz", h.Health))
	mux.HandleFunc("GET /test-qr", loggingMiddleware("GET /test-qr", h.TestQR))
	mux.HandleFunc("GET /logout", loggingMiddleware("GET /logout", h.Logout))

	// Catch-all for unmatched routes
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		log.Printf("[WARN] Unmatched route: %s %s from %s", r.Method, r.RequestURI, r.RemoteAddr)
		http.NotFound(w, r)
	})

	log.Println("[ROUTES] All routes registered:")
	if trustEnabled {
		log.Println("  GET  /share              - TrustHandshake entry (modern member login when enabled)")
		log.Println("  GET  /legacy/share       - Original password-protected share form")
	} else {
		log.Println("  GET  /share              - Original password-protected share form")
	}
	log.Println("  POST /share              - Password protected")
	log.Println("  GET  /c/{token}          - Public contact card")
	log.Println("  GET  /c/{token}/vcf      - vCard download")
	log.Println("  GET  /admin              - Password protected dashboard")
	log.Println("  POST /admin/tokens/{id}/revoke")
	log.Println("  POST /admin/tokens/{id}/scan-event")
	log.Println("  GET  /healthz            - Health check")
	log.Println("  GET  /test-qr            - Test QR endpoint")

	addr := ":" + cfg.Port
	log.Printf("[SERVER] Starting HTTP server on %s", addr)
	log.Printf("[SERVER] PID: %d", os.Getpid())

	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatalf("[FATAL] Server error: %v", err)
	}
}

// Keep old cards and the legacy form available without changing their tokens,
// authorization behavior or POST handler. Redirect only the owner's entry pages.
func registerShareEntryRoutes(mux *http.ServeMux, legacyShare http.HandlerFunc, trustEnabled bool, memberEntry http.HandlerFunc) {
    if trustEnabled && memberEntry != nil {
        mux.HandleFunc("GET /share", memberEntry)
        mux.HandleFunc("GET /{$}", memberEntry)
        mux.HandleFunc("GET /legacy/share", func(w http.ResponseWriter, r *http.Request) {
            w.Header().Set("Cache-Control", "no-store")
            http.Redirect(w,r,"/share?view=share",http.StatusTemporaryRedirect)
        })
        return
    }
    mux.HandleFunc("GET /legacy/share", legacyShare)
    if !trustEnabled {
        mux.HandleFunc("GET /share", legacyShare)
        return
    }
    redirect := func(w http.ResponseWriter, r *http.Request) {
        w.Header().Set("Cache-Control", "no-store")
        http.Redirect(w, r, "/trust", http.StatusTemporaryRedirect)
    }
    mux.HandleFunc("GET /share", redirect)
    mux.HandleFunc("GET /{$}", redirect)
}

func loggingMiddleware(route string, handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		log.Printf("[REQUEST] %s %s from %s (User-Agent: %s)", r.Method, r.RequestURI, r.RemoteAddr, r.UserAgent())

		// Wrap response writer to capture status code
		wrapped := &responseWriter{ResponseWriter: w, statusCode: 200}

		handler(wrapped, r)

		log.Printf("[RESPONSE] %s -> %d", route, wrapped.statusCode)
	}
}

type responseWriter struct {
	http.ResponseWriter
	statusCode int
	written    bool
}

func (rw *responseWriter) WriteHeader(code int) {
	if !rw.written {
		rw.statusCode = code
		rw.written = true
		rw.ResponseWriter.WriteHeader(code)
	}
}

func (rw *responseWriter) Write(b []byte) (int, error) {
	if !rw.written {
		rw.written = true
	}
	return rw.ResponseWriter.Write(b)
}
