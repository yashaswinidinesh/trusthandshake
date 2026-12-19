package trust

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"image/png"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/makiuchi-d/gozxing"
	qrdecoder "github.com/makiuchi-d/gozxing/qrcode"
)

// Exercise real HTTPS requests, independent QR decoding, a separate visitor
// cookie jar, policy changes and historical replay using a fresh SQLite DB.
// This is automated integration testing, not a test with a physical camera.
func TestLiveQRInvitationLifecycle(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil { t.Fatal(err) }
	defer db.Close()
	mux := http.NewServeMux()
	host := httptest.NewUnstartedServer(mux)
	base := "https://" + host.Listener.Addr().String()
	const testPassword = "fake-test-only-owner-password"
	server, err := NewServer(db, testPassword, base)
	if err != nil { t.Fatal(err) }
	server.Register(mux)
	host.StartTLS()
	defer host.Close()
	if host.URL != base { t.Fatal("unexpected test origin") }
	jar, err := cookiejar.New(nil)
	if err != nil { t.Fatal(err) }
	owner := host.Client()
	visitor := &http.Client{Transport: owner.Transport, Jar: jar}
	anonymous := &http.Client{Transport: owner.Transport}

	request := func(client *http.Client, method, path string, payload any, authenticated bool, status int) ([]byte, *http.Response) {
		t.Helper()
		var body io.Reader
		if payload != nil {
			encoded, err := json.Marshal(payload)
			if err != nil { t.Fatal(err) }
			body = bytes.NewReader(encoded)
		}
		req, err := http.NewRequest(method, base+path, body)
		if err != nil { t.Fatal(err) }
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Trust-Request", "1")
			req.Header.Set("Origin", base)
		}
		if authenticated { req.SetBasicAuth("admin", testPassword) }
		res, err := client.Do(req)
		if err != nil { t.Fatal(err) }
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil { t.Fatal(err) }
		if res.StatusCode != status { t.Fatalf("%s returned %d, expected %d", method, res.StatusCode, status) }
		return data, res
	}
	decode := func(data []byte, v any) {
		t.Helper()
		if err := json.Unmarshal(data, v); err != nil { t.Fatal(err) }
	}

	const phone = "TEST-PRIVATE-PHONE-42"
	const privateResearch = "TEST-RESEARCH-NEVER-GRANTED"
	request(owner, "POST", "/trust/api/profile", Profile{"name":"QR Test Owner", "email":"owner@example.com", "phone":phone, "research":privateResearch}, true, 200)
	data, _ := request(owner, "POST", "/trust/api/invitations", map[string]any{"fields":[]string{"name","email","phone"}, "ttl_hours":24}, true, 201)
	var invitation struct { ID string `json:"id"`; URL string `json:"url"`; QR string `json:"qr"` }
	decode(data, &invitation)
	if invitation.ID == "" || !strings.HasPrefix(invitation.QR, "data:image/png;base64,") { t.Fatal("missing real QR invitation") }
	imageBytes, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(invitation.QR, "data:image/png;base64,"))
	if err != nil { t.Fatal(err) }
	img, err := png.Decode(bytes.NewReader(imageBytes))
	if err != nil { t.Fatal(err) }
	bitmap, err := gozxing.NewBinaryBitmapFromImage(img)
	if err != nil { t.Fatal(err) }
	scan, err := qrdecoder.NewQRCodeReader().Decode(bitmap, nil)
	if err != nil { t.Fatalf("QR image could not be independently decoded: %v", err) }
	if scan.GetText() != invitation.URL { t.Fatal("QR destination is not the generated invitation URL") }
	if strings.Contains(scan.GetText(), phone) || strings.Contains(scan.GetText(), privateResearch) || strings.Contains(scan.GetText(), "owner@example.com") { t.Fatal("QR must contain only an opaque invitation") }
	scannedURL, err := url.Parse(scan.GetText())
	if err != nil { t.Fatal(err) }
	if scannedURL.Scheme != "https" || scannedURL.Host != host.Listener.Addr().String() || !strings.HasPrefix(scannedURL.Path, "/trust/invite/") || scannedURL.RawQuery != "" { t.Fatal("QR carries an unexpected destination") }
	secret := strings.TrimPrefix(scannedURL.Path, "/trust/invite/")
	if len(secret) != 43 { t.Fatal("invalid opaque invitation token length") }
	t.Log("independent QR decode matched the HTTPS invitation without profile fields")

	// Opening the QR URL, including by a link preview, does not grant access.
	page, _ := request(visitor, "GET", scannedURL.Path, nil, false, 200)
	if strings.Contains(string(page), phone) || strings.Contains(string(page), privateResearch) { t.Fatal("landing page disclosed profile data") }
	request(anonymous, "GET", "/trust/api/card", nil, false, 404)
	_, claimed := request(visitor, "POST", "/trust/api/claim", map[string]string{"token":secret,"name":"QR Test Visitor","email":"visitor@example.com"}, false, 200)
	secure := false
	for _, cookie := range claimed.Cookies() {
		if cookie.Name == "trust_session" && cookie.Secure && cookie.HttpOnly && cookie.SameSite == http.SameSiteStrictMode { secure = true }
	}
	if !secure { t.Fatal("recipient HTTPS session is missing secure cookie flags") }
	request(anonymous, "POST", "/trust/api/claim", map[string]string{"token":secret,"name":"Second Visitor"}, false, 404)

	readCard := func() Card {
		data,_ := request(visitor, "GET", "/trust/api/card", nil, false, 200)
		var card Card
		decode(data,&card)
		return card
	}
	pending := readCard()
	if pending.Status != "pending" || len(pending.Fields) != 0 { t.Fatal("unapproved recipient saw contact information") }
	connection := "/trust/api/connections/" + url.PathEscape(invitation.ID)
	request(owner, "POST", connection+"/decision", map[string]string{"decision":"approve"}, true, 200)
	active := readCard()
	if active.Version != 1 || active.Status != "active" || active.Fields["phone"] != phone || active.Fields["research"] != "" { t.Fatal("approved card did not enforce field permissions") }
	request(owner, "POST", connection+"/grant", map[string]any{"expected_version":1,"fields":[]string{"name","email"}}, true, 200)
	reduced := readCard()
	if reduced.Version != 2 || reduced.Fields["phone"] != "" || reduced.Decisions["phone"] != "deny" || reduced.Fields["email"] != "owner@example.com" { t.Fatal("versioned reduction did not remove phone access") }
	data,_ = request(owner, "GET", "/trust/api/workspace", nil, true, 200)
	var workspace struct { Events []Event `json:"events"` }
	decode(data,&workspace)
	replayed := false
	for _, event := range workspace.Events {
		if event.Field == "phone" && event.Version == 1 && event.Decision == "allow" && event.CurrentVersion == 2 && event.CurrentDecision == "deny" { replayed = true }
	}
	if !replayed { t.Fatal("historical allow was not replayed against grant v2") }
	request(owner, "POST", connection+"/decision", map[string]string{"decision":"revoke"}, true, 200)
	revoked := readCard()
	if revoked.Status != "revoked" || len(revoked.Fields) != 0 { t.Fatal("revoked connection still disclosed contact data") }
	request(anonymous, "GET", "/trust/api/card", nil, false, 404)
	t.Log("HTTPS visitor request, approval, v2 permission reduction, replay and revocation passed")
}
