package handlers

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/villatux/share-contact/internal/config"
	"github.com/villatux/share-contact/internal/qr"
	"github.com/villatux/share-contact/internal/store"
	"github.com/villatux/share-contact/internal/vcard"
)

type Handler struct {
	cfg *config.Config
	db  *store.DB
}

func NewHandler(cfg *config.Config, db *store.DB) *Handler {
	return &Handler{cfg: cfg, db: db}
}

func (h *Handler) requireAuth(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Cache-Control", "no-store")
	// Retire the legacy cookie that contained the administrator password itself.
	// Basic Auth uses the same realm as the new TrustHandshake owner workspace.
	if _, err := r.Cookie("auth_token"); err == nil {
		http.SetCookie(w, &http.Cookie{Name:"auth_token", Value:"", Path:"/", HttpOnly:true, Secure:true, SameSite:http.SameSiteLaxMode, MaxAge:-1})
	}
	user, pass, ok := r.BasicAuth()
	given, want := sha256.Sum256([]byte(pass)), sha256.Sum256([]byte(h.cfg.AdminPassword))
	if ok && user == "admin" && h.cfg.AdminPassword != "" && subtle.ConstantTimeCompare(given[:],want[:]) == 1 {
		return true
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="TrustHandshake", charset="UTF-8"`)
	http.Error(w,"Authentication required",http.StatusUnauthorized)
	return false
}

func (h *Handler) ShareForm(w http.ResponseWriter, r *http.Request) {
	log.Printf("[SHARE_FORM] GET /share from %s", getClientIP(r))
	if !h.requireAuth(w, r) {
		log.Printf("[SHARE_FORM] Auth failed for %s", getClientIP(r))
		return
	}

	log.Printf("[SHARE_FORM] Rendering share form")
	tmpl := template.Must(template.New("share").Parse(shareFormHTML))
	data := map[string]interface{}{
		"TTLOptions":   h.cfg.TTLOptions,
		"DefaultTTL":   h.cfg.DefaultTTLDays,
	}
	if err := tmpl.Execute(w, data); err != nil {
		log.Printf("[ERROR] Share form template error: %v", err)
	}
}

func (h *Handler) ShareCreate(w http.ResponseWriter, r *http.Request) {
	log.Printf("[DEBUG] ShareCreate handler called")

	if !h.requireAuth(w, r) {
		log.Printf("[DEBUG] Auth failed, returning")
		return
	}

	log.Printf("[DEBUG] Auth passed, parsing form")
	r.ParseForm()
	ttlStr := r.FormValue("ttl")
	oneTimeUse := r.FormValue("one_time_use") == "on"
	label := r.FormValue("label")

	ttl, _ := strconv.Atoi(ttlStr)
	if ttl == 0 {
		ttl = h.cfg.DefaultTTLDays
	}

	tokenID := generateRandomToken(10)
	token, err := h.db.CreateToken(tokenID, label, ttl, oneTimeUse)
	if err != nil {
		log.Printf("[ERROR] Failed to create token: %v", err)
		http.Error(w, "Failed to create token", http.StatusInternalServerError)
		return
	}

	cardURL := h.cfg.BaseURL + "/c/" + token.ID

	qrPNG, err := qr.GenerateInvitationQRCodeBase64(cardURL)
	if err != nil {
		log.Printf("[ERROR] QR generation failed: %v", err)
		http.Error(w, "Failed to generate QR", http.StatusInternalServerError)
		return
	}
	qrDataURI := "data:image/png;base64," + qrPNG

	// Verify it looks like a data URI
	if !strings.HasPrefix(qrDataURI, "data:image/png;base64,") {
		log.Printf("[ERROR] Invalid QR data URI format!")
		http.Error(w, "Invalid QR data", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	// The data URI is created by our QR generator, not by a request parameter.
	tmpl := template.Must(template.New("qr-result").Parse(qrDisplayHTML))
	heading := h.cfg.Contact.CardReadyHeading
	if heading == "" { heading = "Contact card ready" }
	data := struct {
		Heading, CardURL, ExpiresAt string
		QRDataURI template.URL
		OneTimeUse bool
	}{
		Heading: heading, CardURL: cardURL,
		ExpiresAt: token.ExpiresAt.Format("2006-01-02 15:04:05"),
		QRDataURI: template.URL(qrDataURI), OneTimeUse: oneTimeUse,
	}
	if err := tmpl.Execute(w,data); err != nil {
		log.Printf("[QR] Result rendering failed: %v",err)
	}

}

func (h *Handler) CardPage(w http.ResponseWriter, r *http.Request) {
	tokenID := r.PathValue("token")

	token, err := h.db.GetToken(tokenID)
	if err != nil {
		log.Printf("Error fetching token: %v", err)
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}

	if token == nil || token.Revoked {
		writeRFIDGone(w)
		return
	}

	// RFID handouts are only reachable through /t/{tag}, which enforces the handout rules.
	if token.Channel == "rfid" {
		writeRFIDGone(w)
		return
	}

	if time.Now().After(token.ExpiresAt) || token.ExpiredAfterUse {
		writeRFIDGone(w)
		return
	}

	go func() {
		h.db.LogScan(tokenID, getClientIP(r), r.UserAgent(), "", false)
		if token.OneTimeUse {
			h.db.MarkTokenUsed(tokenID)
		}
	}()

	h.renderCard(w, "/c/"+tokenID+"/vcf")
}

// renderCard writes the contact card. saveURL is the link behind "Save Contact".
func (h *Handler) renderCard(w http.ResponseWriter, saveURL string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	tmpl := template.Must(template.New("card").Parse(cardPageHTML))
	data := map[string]interface{}{
		"Name": h.cfg.Contact.Name, "Title": h.cfg.Contact.Title, "Email": h.cfg.Contact.Email,
		"Phone": h.cfg.Contact.Phone, "Website": h.cfg.Contact.Website, "LinkedIn": h.cfg.Contact.LinkedIn,
		"Photo": h.contactPhoto(), "Initials": contactInitials(h.cfg.Contact.Name), "SaveURL": saveURL,
	}
	if err := tmpl.Execute(w,data); err != nil {
		log.Printf("[CARD] Rendering failed: %v",err)
	}
}

func contactInitials(name string) string {
	var result []rune
	for _, part := range strings.Fields(name) {
		for _, first := range part { result = append(result, first); break }
		if len(result)==2 { break }
	}
	if len(result)==0 { return "TH" }
	return strings.ToUpper(string(result))
}

// The optional photo is delivered only with an authorized legacy card, not
// through a separate public file endpoint. Limit size and raster image types.
func (h *Handler) contactPhoto() template.URL {
	name := "photo.jpg"
	if h.cfg.Contact.PhotoPath!="" { name=filepath.Base(h.cfg.Contact.PhotoPath) }
	if name=="." || name==".." || name=="" { return "" }
	f,err:=os.Open(filepath.Join(h.cfg.DataDir,name))
	if err!=nil { return "" }
	defer f.Close()
	info,err:=f.Stat()
	if err!=nil || !info.Mode().IsRegular() || info.Size()>2*1024*1024 { return "" }
	data,err:=io.ReadAll(io.LimitReader(f,2*1024*1024+1))
	if err!=nil || len(data)>2*1024*1024 { return "" }
	mime:=http.DetectContentType(data)
	if mime!="image/png" && mime!="image/jpeg" && mime!="image/gif" { return "" }
	return template.URL("data:"+mime+";base64,"+base64.StdEncoding.EncodeToString(data))
}

func (h *Handler) DownloadVCard(w http.ResponseWriter, r *http.Request) {
	tokenID := r.PathValue("token")

	token, err := h.db.GetToken(tokenID)
	if err != nil || token == nil || token.Revoked {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}

	// RFID handouts are only reachable through /t/{tag}/vcf, which enforces
	// the handout rules. A handout's own vCard URL must not bypass them.
	if token.Channel == "rfid" {
		writeRFIDGone(w)
		return
	}

	if time.Now().After(token.ExpiresAt) || token.ExpiredAfterUse {
		w.WriteHeader(http.StatusGone)
		w.Write([]byte("This link has expired"))
		return
	}

	vCardContent, err := vcard.GenerateVCard(h.cfg)
	if err != nil {
		log.Printf("Error generating vCard: %v", err)
		http.Error(w, "Failed to generate vCard", http.StatusInternalServerError)
		return
	}

	go func() {
		h.db.LogScan(tokenID, getClientIP(r), r.UserAgent(), "", true)
	}()

	w.Header().Set("Content-Type", "text/vcard")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.vcf"`, h.cfg.Contact.Name))
	w.Write([]byte(vCardContent))
}

func (h *Handler) AdminDashboard(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuth(w, r) {
		return
	}

	tokens, err := h.db.GetAllTokens()
	if err != nil {
		log.Printf("Error fetching tokens: %v", err)
		http.Error(w, "Failed to fetch tokens", http.StatusInternalServerError)
		return
	}

	type TokenStat struct {
		Token         store.Token
		Status        string // "Pending", "Visited", "Revoked"
		ScanCount     int
		UniqueIPs     int
		VCFCount      int
		LastAccess    string
		LastAccessTs  int64 // Unix timestamp for sorting
	}

	var tokenStats []TokenStat
	for _, token := range tokens {
		stats, err := h.db.GetScanStats(token.ID)
		if err != nil {
			log.Printf("Error getting stats for token %s: %v", token.ID, err)
			continue
		}

		scans, _ := h.db.GetScans(token.ID)
		lastAccess := ""
		lastAccessTs := int64(0)

		if len(scans) > 0 {
			lastAccess = scans[0].Timestamp.Format("2006-01-02 15:04:05")
			lastAccessTs = scans[0].Timestamp.Unix()
		}

		// Determine status
		status := "Pending"
		if token.Revoked {
			status = "Revoked"
		} else if token.ClosedAt != nil {
			status = "Closed"
		} else if len(scans) > 0 {
			status = "Visited"
		}

		tokenStats = append(tokenStats, TokenStat{
			Token:        token,
			Status:       status,
			ScanCount:    stats["total_scans"].(int),
			UniqueIPs:    len(stats["unique_ips"].(map[string]bool)),
			VCFCount:     stats["vcf_downloads"].(int),
			LastAccess:   lastAccess,
			LastAccessTs: lastAccessTs,
		})
	}

	// Apply filtering
	statusFilter := strings.ToLower(r.URL.Query().Get("status"))
	if statusFilter == "all" { statusFilter = "" }
	if statusFilter != "" && statusFilter != "all" {
		filtered := []TokenStat{}
		for _, ts := range tokenStats {
			if strings.EqualFold(ts.Status, statusFilter) {
				filtered = append(filtered, ts)
			}
		}
		tokenStats = filtered
	}

	// Apply sorting
	sortBy := r.URL.Query().Get("sort")
	switch sortBy {
	case "oldest":
		sort.Slice(tokenStats, func(i, j int) bool {
			return tokenStats[i].Token.CreatedAt.Before(tokenStats[j].Token.CreatedAt)
		})
	case "recent_access":
		sort.Slice(tokenStats, func(i, j int) bool {
			return tokenStats[i].LastAccessTs > tokenStats[j].LastAccessTs
		})
	case "first_access":
		sort.Slice(tokenStats, func(i, j int) bool {
			return tokenStats[i].LastAccessTs < tokenStats[j].LastAccessTs
		})
	default: // "newest"
		sort.Slice(tokenStats, func(i, j int) bool {
			return tokenStats[i].Token.CreatedAt.After(tokenStats[j].Token.CreatedAt)
		})
	}

	tmpl := template.Must(template.New("admin").Parse(adminDashboardHTML))
	data := map[string]interface{}{
		"Tokens":       tokenStats,
		"StatusFilter": statusFilter,
		"SortBy":       sortBy,
	}
	tmpl.Execute(w, data)
}

func (h *Handler) RevokeToken(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuth(w, r) {
		return
	}

	tokenID := r.PathValue("id")
	if err := h.db.RevokeToken(tokenID); err != nil {
		log.Printf("Error revoking token: %v", err)
		http.Error(w, "Failed to revoke token", http.StatusInternalServerError)
		return
	}

	w.Header().Set("HX-Redirect", "/admin")
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) DeleteToken(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuth(w, r) {
		return
	}

	tokenID := r.PathValue("id")
	if err := h.db.DeleteToken(tokenID); err != nil {
		log.Printf("[ERROR] Failed to delete token %s: %v", tokenID, err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"error":"Failed to delete token"}`))
		return
	}

	log.Printf("[ADMIN] Token %s deleted", tokenID)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`{"success":true}`))
}

func (h *Handler) GetScanDetails(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuth(w, r) {
		return
	}

	tokenID := r.PathValue("id")
	scans, err := h.db.GetScans(tokenID)
	if err != nil {
		log.Printf("[ERROR] Failed to get scans for token %s: %v", tokenID, err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"error":"Failed to fetch scans"}`))
		return
	}

	type ScanDetail struct {
		Timestamp   string
		IP          string
		Browser     string
		BrowserIcon string
		OS          string
		Device      string
		Country     string
		SavedVCF    bool
	}

	var details []ScanDetail
	uniqueIPs := make(map[string]bool)

	for _, scan := range scans {
		device := parseUserAgent(scan.UserAgent)
		uniqueIPs[scan.IPAddress] = true

		details = append(details, ScanDetail{
			Timestamp:   scan.Timestamp.Format("Jan 02, 3:04 PM"),
			IP:          scan.IPAddress,
			Browser:     device.Browser,
			BrowserIcon: device.Icon,
			OS:          device.OS,
			Device:      device.Device,
			Country:     scan.Country,
			SavedVCF:    scan.SavedVCF,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	response := map[string]interface{}{
		"success":    true,
		"total":      len(scans),
		"unique_ips": len(uniqueIPs),
		"scans":      details,
	}

	encoded, _ := json.Marshal(response)
	w.Write(encoded)
}

func (h *Handler) LogScanEvent(w http.ResponseWriter, r *http.Request) {
	tokenID := r.PathValue("id")

	if err := h.db.LogScan(tokenID, getClientIP(r), r.UserAgent(), "", false); err != nil {
		log.Printf("Error logging scan: %v", err)
	}

	w.WriteHeader(http.StatusOK)
}

func (h *Handler) Health(w http.ResponseWriter, r *http.Request) {
	log.Printf("[HEALTH] Health check from %s", getClientIP(r))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`{"status":"ok"}`))
	log.Printf("[HEALTH] Health check OK")
}

func (h *Handler) TestQR(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuth(w,r) { return }
	const payload = "TrustHandshake QR diagnostic"
	png,err:=qr.GenerateInvitationQRCodeBase64(payload)
	if err!=nil { http.Error(w,"Failed to create diagnostic QR",http.StatusInternalServerError);return }
	w.Header().Set("Content-Type","text/html; charset=utf-8")
	tmpl:=template.Must(template.New("qr-diagnostics").Parse(testQRHTML))
	if err:=tmpl.Execute(w,struct{Payload string;QRDataURI template.URL}{payload,template.URL("data:image/png;base64,"+png)});err!=nil{
		log.Printf("[TEST] QR diagnostics rendering failed: %v",err)
	}
}

func generateRandomToken(length int) string {
	b := make([]byte, length)
	rand.Read(b)
	return base64.URLEncoding.EncodeToString(b)[:length]
}

func getClientIP(r *http.Request) string {
	if ip := r.Header.Get("X-Forwarded-For"); ip != "" {
		return strings.Split(ip, ",")[0]
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	return ip
}

type DeviceInfo struct {
	Browser string // "Chrome", "Safari", "Firefox", etc.
	Version string // "131"
	OS      string // "macOS", "Windows", "iOS", etc.
	Device  string // "Desktop", "Mobile", "Tablet"
	Icon    string // Browser emoji
}

func parseUserAgent(ua string) DeviceInfo {
	info := DeviceInfo{Browser: "Unknown", Version: "", OS: "Unknown", Device: "Desktop", Icon: "🌐"}

	// Detect browser
	switch {
	case strings.Contains(ua, "Chrome") && !strings.Contains(ua, "Chromium") && !strings.Contains(ua, "Edge"):
		info.Browser = "Chrome"
		info.Icon = "🔵"
		if idx := strings.Index(ua, "Chrome/"); idx != -1 {
			parts := strings.Split(ua[idx+7:], ".")
			info.Version = parts[0]
		}
	case strings.Contains(ua, "Safari") && !strings.Contains(ua, "Chrome"):
		info.Browser = "Safari"
		info.Icon = "🧭"
		if idx := strings.Index(ua, "Version/"); idx != -1 {
			parts := strings.Split(ua[idx+8:], ".")
			info.Version = parts[0]
		}
	case strings.Contains(ua, "Firefox"):
		info.Browser = "Firefox"
		info.Icon = "🦊"
		if idx := strings.Index(ua, "Firefox/"); idx != -1 {
			parts := strings.Split(ua[idx+8:], ".")
			info.Version = parts[0]
		}
	case strings.Contains(ua, "Edge"):
		info.Browser = "Edge"
		info.Icon = "💙"
		if idx := strings.Index(ua, "Edg/"); idx != -1 {
			parts := strings.Split(ua[idx+4:], ".")
			info.Version = parts[0]
		}
	case strings.Contains(ua, "Opera"):
		info.Browser = "Opera"
		info.Icon = "🎭"
	}

	// Detect OS
	switch {
	case strings.Contains(ua, "Windows"):
		info.OS = "Windows"
	case strings.Contains(ua, "Macintosh"):
		info.OS = "macOS"
	case strings.Contains(ua, "iPhone"):
		info.OS = "iOS"
		info.Device = "Mobile"
	case strings.Contains(ua, "iPad"):
		info.OS = "iPadOS"
		info.Device = "Tablet"
	case strings.Contains(ua, "Android"):
		if strings.Contains(ua, "Mobile") {
			info.OS = "Android"
			info.Device = "Mobile"
		} else {
			info.OS = "Android"
			info.Device = "Tablet"
		}
	case strings.Contains(ua, "Linux"):
		info.OS = "Linux"
	}

	return info
}

func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control","no-store")
	http.SetCookie(w,&http.Cookie{Name:"auth_token",Path:"/",Value:"",MaxAge:-1,HttpOnly:true,Secure:true,SameSite:http.SameSiteLaxMode})
	// HTTP Basic credentials may still be cached by the browser. The new UI
	// deliberately does not advertise this compatibility URL as a logout.
	http.Redirect(w,r,"/share",http.StatusSeeOther)
}
