package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/villatux/share-contact/internal/config"
	"github.com/villatux/share-contact/internal/store"
)

func newTestHandler(t *testing.T) (*Handler, *store.DB, *http.ServeMux) {
	t.Helper()
	db, err := store.NewDB(t.TempDir())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	cfg := &config.Config{
		BaseURL:       "https://example.test",
		AdminPassword: "secret",
		Contact:       config.Contact{Name: "Test Person", Email: "t@example.test"},
	}
	h := NewHandler(cfg, db)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /t/{tag}", h.RFIDCardPage)
	mux.HandleFunc("GET /t/{tag}/vcf", h.RFIDSaveVCard)
	mux.HandleFunc("GET /c/{token}", h.CardPage)
	mux.HandleFunc("GET /c/{token}/vcf", h.DownloadVCard)
	mux.HandleFunc("POST /admin/tags/{tag}/handouts", h.CreateHandout)
	return h, db, mux
}

func get(mux http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func handoutFor(t *testing.T, db *store.DB, tag, id, name string) *store.Token {
	t.Helper()
	far := time.Date(2999, 12, 31, 0, 0, 0, 0, time.UTC)
	tok, err := db.CreateHandout(tag, id, name, far)
	if err != nil {
		t.Fatalf("CreateHandout(%s): %v", name, err)
	}
	return tok
}

func TestRFIDShowableRules(t *testing.T) {
	now := time.Now()
	viewedAt := func(ago time.Duration) *time.Time {
		v := now.Add(-ago)
		return &v
	}
	closedAt := now
	cases := []struct {
		name string
		tok  *store.Token
		want bool
	}{
		{"nil handout", nil, false},
		{"unviewed", &store.Token{}, true},
		{"viewed just now", &store.Token{FirstViewedAt: viewedAt(0)}, true},
		{"viewed inside grace", &store.Token{FirstViewedAt: viewedAt(RFIDGracePeriod - time.Second)}, true},
		{"viewed past grace", &store.Token{FirstViewedAt: viewedAt(RFIDGracePeriod + time.Second)}, false},
		{"closed", &store.Token{ClosedAt: &closedAt}, false},
		{"revoked", &store.Token{Revoked: true}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := rfidShowable(c.tok, now); got != c.want {
				t.Errorf("rfidShowable = %v, want %v", got, c.want)
			}
		})
	}
}

func TestRFIDHandoutFlow(t *testing.T) {
	_, db, mux := newTestHandler(t)

	if err := db.CreateTag("rfid-contact", "sticker"); err != nil {
		t.Fatal(err)
	}

	// Nothing handed out yet: empty page.
	if rec := get(mux, "/t/rfid-contact"); rec.Code != http.StatusGone {
		t.Fatalf("no handout: status %d, want 410", rec.Code)
	}

	// Handing out makes David's handout active.
	handoutFor(t, db, "rfid-contact", "h-david", "David")

	// First tap shows the card.
	rec := get(mux, "/t/rfid-contact")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Save Contact") {
		t.Fatalf("first tap: status %d, body missing card", rec.Code)
	}
	// html/template escapes "/" inside a JS string as "\/".
	if !strings.Contains(rec.Body.String(), `href="/t/rfid-contact/vcf"`) {
		t.Errorf("card should link Save Contact to the tag vCard URL")
	}

	// Reload inside the grace period still shows the card.
	if rec := get(mux, "/t/rfid-contact"); rec.Code != http.StatusOK {
		t.Fatalf("reload inside grace: status %d, want 200", rec.Code)
	}

	// The handout's own QR-style URLs must not expose RFID handouts.
	if rec := get(mux, "/c/h-david"); rec.Code != http.StatusGone {
		t.Errorf("/c/{rfid handout}: status %d, want 410", rec.Code)
	}
	if rec := get(mux, "/c/h-david/vcf"); rec.Code != http.StatusGone {
		t.Errorf("/c/{rfid handout}/vcf: status %d, want 410", rec.Code)
	}
}

func TestRFIDHandoverClosesPreviousHandout(t *testing.T) {
	_, db, mux := newTestHandler(t)
	if err := db.CreateTag("rfid-contact", ""); err != nil {
		t.Fatal(err)
	}

	david := handoutFor(t, db, "rfid-contact", "h-david", "David")
	if rec := get(mux, "/t/rfid-contact"); rec.Code != http.StatusOK {
		t.Fatalf("David's first tap: status %d", rec.Code)
	}

	// Hand the tag to Ana. David's handout is closed right away.
	ana := handoutFor(t, db, "rfid-contact", "h-ana", "Ana")

	active, err := db.GetActiveHandout("rfid-contact")
	if err != nil || active == nil || active.ID != ana.ID {
		t.Fatalf("active handout = %+v, want Ana", active)
	}

	old, err := db.GetToken(david.ID)
	if err != nil {
		t.Fatal(err)
	}
	if old.ClosedAt == nil {
		t.Errorf("David's handout should be closed after handover")
	}

	// Ana sees the card. David's vCard link no longer works, even if he kept it.
	if rec := get(mux, "/t/rfid-contact"); rec.Code != http.StatusOK {
		t.Errorf("Ana's first tap: status %d, want 200", rec.Code)
	}
	if rec := get(mux, "/t/rfid-contact/vcf"); rec.Code != http.StatusOK {
		t.Errorf("tag vCard for Ana: status %d, want 200", rec.Code)
	}
}

func TestRFIDDeactivatedTagShowsNothing(t *testing.T) {
	_, db, mux := newTestHandler(t)
	if err := db.CreateTag("rfid-contact", ""); err != nil {
		t.Fatal(err)
	}
	handoutFor(t, db, "rfid-contact", "h-david", "David")

	if err := db.DeactivateTag("rfid-contact"); err != nil {
		t.Fatal(err)
	}
	if rec := get(mux, "/t/rfid-contact"); rec.Code != http.StatusGone {
		t.Errorf("deactivated tag: status %d, want 410", rec.Code)
	}
	if rec := get(mux, "/t/unknown-tag"); rec.Code != http.StatusGone {
		t.Errorf("unknown tag: status %d, want 410", rec.Code)
	}
}

func TestRFIDClaimIsOneTime(t *testing.T) {
	_, db, _ := newTestHandler(t)
	if err := db.CreateTag("rfid-contact", ""); err != nil {
		t.Fatal(err)
	}
	tok := handoutFor(t, db, "rfid-contact", "h-david", "David")

	first, err := db.ClaimFirstView(tok.ID, time.Now())
	if err != nil || !first {
		t.Fatalf("first claim = %v, %v; want true, nil", first, err)
	}
	second, err := db.ClaimFirstView(tok.ID, time.Now())
	if err != nil || second {
		t.Fatalf("second claim = %v, %v; want false, nil", second, err)
	}
}

func TestAdminPagesRender(t *testing.T) {
	h, db, _ := newTestHandler(t)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /rfid", h.RFIDAdminPage)
	mux.HandleFunc("GET /admin", h.AdminDashboard)
	mux.HandleFunc("POST /admin/tags", h.CreateTag)
	mux.HandleFunc("POST /admin/tokens/{id}/edit", h.EditToken)

	if err := db.CreateTag("rfid-contact", "sticker"); err != nil {
		t.Fatal(err)
	}
	handoutFor(t, db, "rfid-contact", "h-david", "David")
	if _, err := db.CreateToken("qr-john", "John from AWS", 3, false); err != nil {
		t.Fatal(err)
	}

	authed := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		req.SetBasicAuth("admin", "secret")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	rec := authed(http.MethodGet, "/rfid", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("/rfid status %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "David") || !strings.Contains(rec.Body.String(), "rfid-contact") {
		t.Errorf("/rfid should list the tag and David's handout")
	}

	rec = authed(http.MethodGet, "/admin", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("/admin status %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "David") || !strings.Contains(body, "John from AWS") {
		t.Errorf("/admin should show both the RFID recipient and the QR label")
	}

	// Creating a tag with a bad path is rejected without creating anything.
	rec = authed(http.MethodPost, "/admin/tags", "id=Bad+Name&label=x")
	if rec.Code != http.StatusSeeOther {
		t.Errorf("bad tag path: status %d, want redirect", rec.Code)
	}
	if tags, _ := db.ListTags(); len(tags) != 1 {
		t.Errorf("bad tag path should not create a tag, have %d tags", len(tags))
	}

	// Relabel a QR code: the label changes and the token ID stays.
	rec = authed(http.MethodPost, "/admin/tokens/qr-john/edit", "label=John+Smith&recipient_name=John+S")
	if rec.Code != http.StatusOK {
		t.Fatalf("edit status %d", rec.Code)
	}
	tok, _ := db.GetToken("qr-john")
	if tok == nil || tok.Label != "John Smith" || tok.RecipientName != "John S" || tok.ID != "qr-john" {
		t.Errorf("after edit token = %+v", tok)
	}
}
