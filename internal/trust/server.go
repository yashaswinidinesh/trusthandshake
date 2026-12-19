package trust

import (
    "crypto/sha256"
    "crypto/subtle"
    "embed"
    "encoding/json"
    "errors"
    "io"
    "log"
    "mime"
    "net/http"
    "net/url"
    "strings"
    "sync"

    "github.com/villatux/share-contact/internal/qr"
)

//go:embed web/*
var assets embed.FS

type Server struct {
    store *Store
    mailer VerificationMailer
    members *memberAccess
    passwordHash [32]byte
    base *url.URL
    // Serialize changes and response release in this single server process.
    // A distributed deployment would require a shared enforcement boundary.
    gate sync.Mutex
}

func NewServer(s *Store, adminPassword, baseURL string) (*Server,error) {
    u,err:=url.Parse(baseURL)
    if err!=nil || u.Host=="" || u.User!=nil || (u.Scheme!="http"&&u.Scheme!="https") || (u.Path!=""&&u.Path!="/") || u.RawQuery!=""||u.Fragment!="" { return nil,ErrInvalid }
    if u.Scheme=="http" && u.Hostname()!="localhost" && u.Hostname()!="127.0.0.1" && u.Hostname()!="::1" { return nil,ErrInvalid }
    if adminPassword=="" {return nil,ErrInvalid}
    u.Path=""
    return &Server{store:s,passwordHash:sha256.Sum256([]byte(adminPassword)),base:u},nil
}
// SetVerificationMailer must be called before Register or serving requests.
func (s *Server) SetVerificationMailer(m VerificationMailer) { s.mailer=m }

func securityHeaders(w http.ResponseWriter) {
    w.Header().Set("Cache-Control","no-store")
    w.Header().Set("X-Content-Type-Options","nosniff")
    w.Header().Set("Referrer-Policy","no-referrer")
    w.Header().Set("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
}
func (s *Server) admin(w http.ResponseWriter,r *http.Request) bool {
    user,pass,ok:=r.BasicAuth(); h:=sha256.Sum256([]byte(pass))
    if !ok || user!="admin" || subtle.ConstantTimeCompare(h[:],s.passwordHash[:])!=1 {
        w.Header().Set("WWW-Authenticate",`Basic realm="TrustHandshake", charset="UTF-8"`)
        jsonResponse(w,http.StatusUnauthorized,map[string]string{"error":"Authentication required"})
        return false
    }
    return true
}
func jsonResponse(w http.ResponseWriter,status int,data any) {
    securityHeaders(w);w.Header().Set("Content-Type","application/json; charset=utf-8");w.WriteHeader(status);_ =json.NewEncoder(w).Encode(data)
}
func fail(w http.ResponseWriter,err error) {
    switch {
    case errors.Is(err,ErrInvalid):jsonResponse(w,http.StatusBadRequest,map[string]string{"error":"Invalid input or unsupported permission expansion. Create a new invitation to add fields."})
    case errors.Is(err,ErrProof):jsonResponse(w,http.StatusForbidden,map[string]string{"error":"Incorrect verification details or too many attempts. Ask the owner for a fresh invitation if locked."})
    case errors.Is(err,ErrNotFound):jsonResponse(w,http.StatusNotFound,map[string]string{"error":"Invitation or session is not available."})
    case errors.Is(err,ErrConflict):jsonResponse(w,http.StatusConflict,map[string]string{"error":"State has changed. Refresh and try again."})
    default:log.Printf("[TRUST] Request failed: %T",err);jsonResponse(w,http.StatusInternalServerError,map[string]string{"error":"Server error"})
    }
}
// Decode bounded JSON, disallow unknown fields and require an explicit same-origin
// application header. We do not enable CORS. A browser cross-origin form cannot
// supply the custom header and a cross-origin fetch cannot complete its preflight.
func (s *Server) decode(w http.ResponseWriter,r *http.Request,v any) bool {
    securityHeaders(w)
    kind,_,err:=mime.ParseMediaType(r.Header.Get("Content-Type"))
    origin:=r.Header.Get("Origin")
    if err!=nil||kind!="application/json"||r.Header.Get("X-Trust-Request")!="1"||(origin!=""&&origin!=s.base.Scheme+"://"+s.base.Host){
        jsonResponse(w,http.StatusForbidden,map[string]string{"error":"Use the same-origin application to submit changes"});return false
    }
    d:=json.NewDecoder(http.MaxBytesReader(w,r.Body,32*1024));d.DisallowUnknownFields()
    if err=d.Decode(v);err!=nil{fail(w,ErrInvalid);return false}
    var extra any;if err=d.Decode(&extra);err!=io.EOF{fail(w,ErrInvalid);return false};return true
}

func (s *Server) Register(mux *http.ServeMux) {
    if s.members!=nil{s.registerMembers(mux)}
    mux.HandleFunc("GET /trust",func(w http.ResponseWriter,r *http.Request){securityHeaders(w);if !s.admin(w,r){return};serveAsset(w,"index.html","text/html; charset=utf-8")})
    mux.HandleFunc("GET /trust/invite/{token}",func(w http.ResponseWriter,r *http.Request){serveAsset(w,"index.html","text/html; charset=utf-8")})
    mux.HandleFunc("GET /trust/recipient",func(w http.ResponseWriter,r *http.Request){serveAsset(w,"index.html","text/html; charset=utf-8")})
    mux.HandleFunc("GET /trust/assets/app.css",func(w http.ResponseWriter,r *http.Request){serveAsset(w,"app.css","text/css; charset=utf-8")})
    mux.HandleFunc("GET /trust/assets/app.js",func(w http.ResponseWriter,r *http.Request){serveAsset(w,"app.js","text/javascript; charset=utf-8")})
    mux.HandleFunc("GET /trust/api/workspace",s.workspace)
    mux.HandleFunc("POST /trust/api/profile",s.saveProfile)
    mux.HandleFunc("POST /trust/api/invitations",s.invitation)
    mux.HandleFunc("POST /trust/api/connections/{id}/decision",s.decision)
    mux.HandleFunc("POST /trust/api/connections/{id}/grant",s.grant)
    mux.HandleFunc("POST /trust/api/claim",s.claim)
    mux.HandleFunc("GET /trust/api/invitation/{token}",s.invitationMethod)
    mux.HandleFunc("GET /trust/api/card",s.card)
}
func serveAsset(w http.ResponseWriter,name,kind string) {
    securityHeaders(w)
    b,err:=assets.ReadFile("web/"+name);if err!=nil{http.Error(w,"Not found",http.StatusNotFound);return}
    w.Header().Set("Content-Type",kind);_,_=w.Write(b)
}
func (s *Server) workspace(w http.ResponseWriter,r *http.Request) {
    securityHeaders(w);if !s.admin(w,r){return};s.gate.Lock();defer s.gate.Unlock()
    p,err:=s.store.Profile();if err!=nil{fail(w,err);return}
    c,err:=s.store.Connections();if err!=nil{fail(w,err);return}
    e,err:=s.store.Replay();if err!=nil{fail(w,err);return}
    methods:=[]string{"pairing"};if s.mailer!=nil{methods=append(methods,"email")}
    jsonResponse(w,http.StatusOK,map[string]any{"profile":p,"connections":c,"events":e,"verification_methods":methods,"members_enabled":s.members!=nil})
}
func (s *Server) saveProfile(w http.ResponseWriter,r *http.Request) {
    if !s.admin(w,r){return};var p Profile;if !s.decode(w,r,&p){return};s.gate.Lock();defer s.gate.Unlock()
    if err:=s.store.SaveProfile(p);err!=nil{fail(w,err);return};jsonResponse(w,http.StatusOK,map[string]bool{"saved":true})
}
func (s *Server) invitation(w http.ResponseWriter,r *http.Request) {
    if !s.admin(w,r){return}
    var body struct{Fields []string `json:"fields"`;TTL int `json:"ttl_hours"`;Method string `json:"verification_method"`;Email string `json:"recipient_email"`};if !s.decode(w,r,&body){return}
    // Existing automated clients may still create explicitly self-reported invitations.
    // The production workspace defaults to separate pairing proof.
    if body.Method==""{body.Method="self_reported"}
    if body.Method=="email" && s.mailer==nil{jsonResponse(w,503,map[string]string{"error":"Email delivery is not configured. Choose in-person pairing."});return}
    s.gate.Lock()
    id,secret,code,err:=s.store.NewIdentityInvitation(body.Fields,body.TTL,body.Method,body.Email)
    s.gate.Unlock()
    if err!=nil{fail(w,err);return}
    if body.Method=="email" {
        // No public endpoint can send messages. The authenticated owner designates
        // the mailbox at creation; the code is never returned to a browser.
        if err=s.mailer.SendCode(strings.TrimSpace(body.Email),code);err!=nil {
            s.gate.Lock();revokeErr:=s.store.Decide(id,"revoke");s.gate.Unlock()
            if revokeErr!=nil{log.Printf("[TRUST] Failed to close unsuccessful mail invitation: %T",revokeErr)}
            log.Printf("[TRUST] Verification email delivery failed: %T",err)
            jsonResponse(w,503,map[string]string{"error":"Verification email could not be sent. Create a new invitation."});return
        }
    }
    href:=s.base.String()+"/trust/invite/"+secret
    out:=map[string]string{"id":id,"url":href,"verification_method":body.Method}
    if body.Method=="pairing"{out["pairing_code"]=groupCode(code)}
    png,err:=qr.GenerateInvitationQRCodeBase64(href)
    if err!=nil{out["warning"]="QR image unavailable; use the invitation link."}else{out["qr"]="data:image/png;base64,"+png}
    jsonResponse(w,http.StatusCreated,out)
}
func (s *Server) invitationMethod(w http.ResponseWriter,r *http.Request) {
    method,err:=s.store.InvitationMethod(r.PathValue("token"));if err!=nil{fail(w,err);return}
    jsonResponse(w,http.StatusOK,map[string]string{"verification_method":method})
}
func (s *Server) decision(w http.ResponseWriter,r *http.Request) {
    if !s.admin(w,r){return};var body struct{Decision string `json:"decision"`};if !s.decode(w,r,&body){return}
    s.gate.Lock();defer s.gate.Unlock();if err:=s.store.Decide(r.PathValue("id"),body.Decision);err!=nil{fail(w,err);return};jsonResponse(w,http.StatusOK,map[string]bool{"saved":true})
}
func (s *Server) grant(w http.ResponseWriter,r *http.Request) {
    if !s.admin(w,r){return};var body struct{Expected int `json:"expected_version"`;Fields []string `json:"fields"`};if !s.decode(w,r,&body){return}
    s.gate.Lock();defer s.gate.Unlock();if err:=s.store.NewGrant(r.PathValue("id"),body.Expected,body.Fields);err!=nil{fail(w,err);return};jsonResponse(w,http.StatusOK,map[string]bool{"saved":true})
}
func (s *Server) claim(w http.ResponseWriter,r *http.Request) {
    var body struct{Token string `json:"token"`;Name string `json:"name"`;Email string `json:"email"`;Code string `json:"code"`};if !s.decode(w,r,&body){return}
    s.gate.Lock();defer s.gate.Unlock()
    session,err:=s.store.ClaimWithProof(body.Token,body.Name,body.Email,body.Code);if err!=nil{fail(w,err);return}
    http.SetCookie(w,&http.Cookie{Name:"trust_session",Value:session,Path:"/trust/",HttpOnly:true,Secure:s.base.Scheme=="https",SameSite:http.SameSiteStrictMode,MaxAge:30*24*3600})
    jsonResponse(w,http.StatusOK,map[string]string{"status":"pending"})
}
func (s *Server) card(w http.ResponseWriter,r *http.Request) {
    cookie,err:=r.Cookie("trust_session");if err!=nil{fail(w,ErrNotFound);return}
    fields:=r.URL.Query()["field"]
    if len(fields)==1&&strings.Contains(fields[0],","){fields=strings.Split(fields[0],",")}
    s.gate.Lock();defer s.gate.Unlock()
    out,err:=s.store.ReadCard(cookie.Value,fields);if err!=nil{fail(w,err);return};jsonResponse(w,http.StatusOK,out)
}
