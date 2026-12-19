package handlers

import (
	"bytes"
	"encoding/base64"
	"html"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/makiuchi-d/gozxing"
	qrdecoder "github.com/makiuchi-d/gozxing/qrcode"
)

func decodePageQR(t *testing.T, body string) string {
	t.Helper()
	// Decode the attribute the way the browser resolves it. Go html/template
	// escapes characters such as + as HTML entities; a partial raw Base64
	// regex stops at the first entity and incorrectly truncates the PNG.
	match := regexp.MustCompile(`src="data:image/png;base64,([^"]+)"`).FindStringSubmatch(body)
	if len(match) != 2 { t.Fatal("expected a rendered QR image") }
	value, err := url.PathUnescape(html.UnescapeString(match[1]))
	if err != nil { t.Fatal(err) }
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil { t.Fatal(err) }
	image, err := png.Decode(bytes.NewReader(raw))
	if err != nil { t.Fatal(err) }
	bitmap, err := gozxing.NewBinaryBitmapFromImage(image)
	if err != nil { t.Fatal(err) }
	result, err := qrdecoder.NewQRCodeReader().Decode(bitmap,nil)
	if err != nil { t.Fatal(err) }
	return result.GetText()
}

func TestUnifiedLegacyPages(t *testing.T) {
	h, _, mux := newTestHandler(t)
	h.cfg.TTLOptions = []int{1,3,7}
	h.cfg.DefaultTTLDays = 3
	h.cfg.Contact.CardReadyHeading = "QR ready <script>alert(1)</script>"
	mux.HandleFunc("GET /legacy/share",h.ShareForm)
	mux.HandleFunc("POST /share",h.ShareCreate)
	mux.HandleFunc("GET /rfid",h.RFIDAdminPage)
	mux.HandleFunc("GET /admin",h.AdminDashboard)
	mux.HandleFunc("GET /test-qr",h.TestQR)
	req := func(method,path,body string,admin bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method,path,strings.NewReader(body))
		if body!="" {r.Header.Set("Content-Type","application/x-www-form-urlencoded")}
		if admin {r.SetBasicAuth("admin","secret")}
		w:=httptest.NewRecorder();mux.ServeHTTP(w,r);return w
	}
	for _, path := range []string{"/legacy/share","/rfid","/admin","/test-qr"} {
		if rec:=req("GET",path,"",false);rec.Code!=http.StatusUnauthorized{t.Fatalf("%s not protected",path)}
		rec:=req("GET",path,"",true)
		if rec.Code!=http.StatusOK || !strings.Contains(rec.Body.String(),"TrustHandshake") {t.Fatalf("%s does not render unified UI",path)}
		for _, cookie := range rec.Result().Cookies() {
			if cookie.Name=="auth_token" && cookie.Value!="" {t.Fatal("legacy credential cookie must not be issued")}
		}
	}
	// An old raw-password cookie must never authenticate a request.
	old:=httptest.NewRequest("GET","/legacy/share",nil)
	old.AddCookie(&http.Cookie{Name:"auth_token",Value:"secret"})
	w:=httptest.NewRecorder();mux.ServeHTTP(w,old)
	if w.Code!=http.StatusUnauthorized {t.Fatal("accepted retired credential cookie")}
	form:=req("GET","/legacy/share","",true)
	if !strings.Contains(form.Body.String(),`method="POST" action="/share"`) {t.Fatal("classic form has wrong submission URL")}
	if !strings.Contains(form.Body.String(),`href="/share"`) {t.Fatal("missing unified workspace navigation")}
	result:=req("POST","/share","label=demo&ttl=3",true)
	if result.Code!=http.StatusOK {t.Fatal("compatibility QR creation failed")}
	if strings.Contains(result.Body.String(),"<script>alert(1)</script>") {t.Fatal("unescaped card heading")}
	dst:=decodePageQR(t,result.Body.String())
	u,err:=url.Parse(dst)
	if err!=nil || u.Host!="example.test" || !strings.HasPrefix(u.Path,"/c/"){t.Fatalf("unexpected QR destination: %v",err)}
	card:=req("GET",u.Path,"",false)
	if card.Code!=http.StatusOK || !strings.Contains(card.Body.String(),"TrustHandshake") || !strings.Contains(card.Body.String(),`href="`+u.Path+`/vcf"`){t.Fatal("legacy public card should retain save-contact action")}
	diag:=req("GET","/test-qr","",true)
	if decodePageQR(t,diag.Body.String())!="TrustHandshake QR diagnostic"{t.Fatal("diagnostic image is not a real QR")}
	t.Log("unified owner pages, authenticated diagnostics, classic QR generation and legacy contact card passed")
}
