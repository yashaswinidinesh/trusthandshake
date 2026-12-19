package handlers

import (
	"fmt"
	"html/template"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/villatux/share-contact/internal/store"
	"github.com/villatux/share-contact/internal/vcard"
)

const (
	// RFIDGracePeriod is how long a handout stays viewable after its first
	// view. It covers page reloads, link previews and the time needed to tap
	// "Save Contact". After that the tag shows the empty page.
	RFIDGracePeriod = 5 * time.Minute

	// rfidNoExpiry is stored as expires_at for RFID handouts. A handout ends
	// when it is viewed and the grace period passes, or when it is closed.
	// The sticker itself never expires.
	rfidNoExpiry = 2999
)

var tagSlugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,39}$`)

// rfidShowable reports whether a handout can still be shown at time now.
// A handout is open until it is closed or until the grace period after its
// first view has passed.
func rfidShowable(t *store.Token, now time.Time) bool {
	if t == nil || t.Revoked || t.ClosedAt != nil {
		return false
	}
	if t.FirstViewedAt == nil {
		return true
	}
	return !now.After(t.FirstViewedAt.Add(RFIDGracePeriod))
}

// rfidClaimActive finds the tag's active handout and claims its first view.
// It returns nil when nothing can be shown. Any first access, whether the
// card or the vCard, uses this, so the handout is consumed the same way
// either way.
func (h *Handler) rfidClaimActive(tagID string, now time.Time) (*store.Token, error) {
	active, err := h.db.GetActiveHandout(tagID)
	if err != nil {
		return nil, err
	}
	if !rfidShowable(active, now) {
		return nil, nil
	}

	claimed, err := h.db.ClaimFirstView(active.ID, now)
	if err != nil {
		return nil, err
	}
	if claimed {
		return h.db.GetToken(active.ID)
	}

	// Not claimed: either it was already viewed (still inside the grace
	// period) or it was closed while we were looking. Re-read and check.
	current, err := h.db.GetToken(active.ID)
	if err != nil {
		return nil, err
	}
	if !rfidShowable(current, now) {
		return nil, nil
	}
	return current, nil
}

func writeRFIDGone(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusGone)
	_,_ = w.Write([]byte(unavailableCardHTML))
}

// RFIDCardPage serves the fixed URL written on the sticker, /t/{tag}.
func (h *Handler) RFIDCardPage(w http.ResponseWriter, r *http.Request) {
	tagID := r.PathValue("tag")
	now := time.Now()

	handout, err := h.rfidClaimActive(tagID, now)
	if err != nil {
		log.Printf("[RFID] Error claiming handout for tag %s: %v", tagID, err)
		http.Error(w, "Server error", http.StatusInternalServerError)
		return
	}
	if handout == nil {
		log.Printf("[RFID] Tag %s: nothing to show", tagID)
		writeRFIDGone(w)
		return
	}

	if err := h.db.LogScan(handout.ID, getClientIP(r), r.UserAgent(), "", false); err != nil {
		log.Printf("[RFID] Failed to log scan for handout %s: %v", handout.ID, err)
	}
	log.Printf("[RFID] Tag %s: showing handout %s", tagID, handout.ID)

	h.renderCard(w, "/t/"+tagID+"/vcf")
}

// RFIDSaveVCard serves the vCard for the tag's active handout. It follows
// the same rules as the card page.
func (h *Handler) RFIDSaveVCard(w http.ResponseWriter, r *http.Request) {
	tagID := r.PathValue("tag")
	now := time.Now()

	handout, err := h.rfidClaimActive(tagID, now)
	if err != nil {
		log.Printf("[RFID] Error claiming handout for tag %s: %v", tagID, err)
		http.Error(w, "Server error", http.StatusInternalServerError)
		return
	}
	if handout == nil {
		writeRFIDGone(w)
		return
	}

	if err := h.db.LogScan(handout.ID, getClientIP(r), r.UserAgent(), "", true); err != nil {
		log.Printf("[RFID] Failed to log vCard download for handout %s: %v", handout.ID, err)
	}
	h.writeVCard(w)
}

// ---- Admin ----

// RFIDAdminPage lists the tags and lets you create tags, hand them out, and deactivate them.
func (h *Handler) RFIDAdminPage(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuth(w, r) {
		return
	}

	tags, err := h.db.ListTags()
	if err != nil {
		log.Printf("[ERROR] Failed to list tags: %v", err)
		http.Error(w, "Failed to load tags", http.StatusInternalServerError)
		return
	}

	type TagRow struct {
		Tag        store.Tag
		Active     *store.Token
		ActiveText string
		Scans      int
	}

	var rows []TagRow
	for _, t := range tags {
		row := TagRow{Tag: t}
		active, err := h.db.GetActiveHandout(t.ID)
		if err != nil {
			log.Printf("[ERROR] Failed to get active handout for %s: %v", t.ID, err)
		}
		row.Active = active
		if active != nil {
			scans, _ := h.db.GetScans(active.ID)
			row.Scans = len(scans)
			switch {
			case active.FirstViewedAt == nil:
				row.ActiveText = "Waiting for first tap"
			case rfidShowable(active, time.Now()):
				row.ActiveText = "In grace period (viewed " + active.FirstViewedAt.Format("15:04:05") + ")"
			default:
				row.ActiveText = "Used (viewed " + active.FirstViewedAt.Format("15:04:05") + ")"
			}
		} else {
			row.ActiveText = "No active handout"
		}
		rows = append(rows, row)
	}

	tmpl := template.Must(template.New("rfid").Parse(rfidAdminHTML))
	data := map[string]interface{}{
		"Tags":    rows,
		"BaseURL": h.cfg.BaseURL,
		"Message": r.URL.Query().Get("msg"),
	}
	if err := tmpl.Execute(w, data); err != nil {
		log.Printf("[ERROR] RFID admin template error: %v", err)
	}
}

// CreateTag registers a new tag slug, e.g. "rfid-contact" for /t/rfid-contact.
func (h *Handler) CreateTag(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuth(w, r) {
		return
	}

	r.ParseForm()
	slug := strings.ToLower(strings.TrimSpace(r.FormValue("id")))
	label := strings.TrimSpace(r.FormValue("label"))

	if !tagSlugPattern.MatchString(slug) {
		http.Redirect(w, r, "/rfid?msg="+"Tag+name+must+be+3-40+characters%3A+lowercase+letters%2C+numbers+and+hyphens", http.StatusSeeOther)
		return
	}

	if err := h.db.CreateTag(slug, label); err != nil {
		if err == store.ErrTagExists {
			http.Redirect(w, r, "/rfid?msg=Tag+already+exists", http.StatusSeeOther)
			return
		}
		log.Printf("[ERROR] Failed to create tag %s: %v", slug, err)
		http.Error(w, "Failed to create tag", http.StatusInternalServerError)
		return
	}

	log.Printf("[RFID] Tag %s created", slug)
	http.Redirect(w, r, "/rfid", http.StatusSeeOther)
}

// CreateHandout hands the tag to a new recipient. The previous handout is closed.
func (h *Handler) CreateHandout(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuth(w, r) {
		return
	}

	tagID := r.PathValue("tag")
	r.ParseForm()
	recipient := strings.TrimSpace(r.FormValue("recipient"))
	if recipient == "" {
		http.Redirect(w, r, "/rfid?msg=Recipient+name+is+required", http.StatusSeeOther)
		return
	}

	tag, err := h.db.GetTag(tagID)
	if err != nil || tag == nil {
		http.Error(w, "Tag not found", http.StatusNotFound)
		return
	}

	handoutID := generateRandomToken(10)
	expires := time.Date(rfidNoExpiry, 12, 31, 0, 0, 0, 0, time.UTC)
	if _, err := h.db.CreateHandout(tagID, handoutID, recipient, expires); err != nil {
		log.Printf("[ERROR] Failed to create handout for tag %s: %v", tagID, err)
		http.Error(w, "Failed to create handout", http.StatusInternalServerError)
		return
	}

	log.Printf("[RFID] Tag %s handed to %q (handout %s)", tagID, recipient, handoutID)
	http.Redirect(w, r, "/rfid", http.StatusSeeOther)
}

// DeactivateTag closes the active handout so the tag shows the empty page.
func (h *Handler) DeactivateTag(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuth(w, r) {
		return
	}

	tagID := r.PathValue("tag")
	if err := h.db.DeactivateTag(tagID); err != nil {
		log.Printf("[ERROR] Failed to deactivate tag %s: %v", tagID, err)
		http.Error(w, "Failed to deactivate tag", http.StatusInternalServerError)
		return
	}
	log.Printf("[RFID] Tag %s deactivated", tagID)
	http.Redirect(w, r, "/rfid", http.StatusSeeOther)
}

// EditToken changes the label and recipient name of a QR code or RFID
// handout. The URL and QR image stay the same.
func (h *Handler) EditToken(w http.ResponseWriter, r *http.Request) {
	if !h.requireAuth(w, r) {
		return
	}

	id := r.PathValue("id")
	r.ParseForm()
	label := strings.TrimSpace(r.FormValue("label"))
	recipient := strings.TrimSpace(r.FormValue("recipient_name"))

	token, err := h.db.GetToken(id)
	if err != nil || token == nil {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}

	if err := h.db.UpdateTokenLabels(id, label, recipient); err != nil {
		log.Printf("[ERROR] Failed to edit token %s: %v", id, err)
		http.Error(w, "Failed to update", http.StatusInternalServerError)
		return
	}
	log.Printf("[ADMIN] Token %s relabeled", id)
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"success":true}`))
}

// writeVCard sends the contact as a vCard file.
func (h *Handler) writeVCard(w http.ResponseWriter) {
	content, err := vcard.GenerateVCard(h.cfg)
	if err != nil {
		log.Printf("Error generating vCard: %v", err)
		http.Error(w, "Failed to generate vCard", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/vcard")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.vcf"`, h.cfg.Contact.Name))
	w.Write([]byte(content))
}
