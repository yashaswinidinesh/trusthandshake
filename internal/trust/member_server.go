package trust

import (
    "errors"
    "log"
    "net"
    "net/http"
    "strings"
    "sync"
    "time"

    "github.com/villatux/share-contact/internal/qr"
)

const memberCookie = "trust_member"
type windowCounter struct{ start time.Time; count int }
type memberAccess struct { mu sync.Mutex; counters map[string]windowCounter; hashes chan struct{} }
// Member self-registration is explicit, isolated from administrator authentication.
// Enable before Register, and only on a deliberately configured test/host instance.
func (s *Server) EnableMembers(){s.members=&memberAccess{counters:map[string]windowCounter{},hashes:make(chan struct{},2)}}
func (m *memberAccess) allow(key string,max int)bool{
    m.mu.Lock();defer m.mu.Unlock();now:=time.Now()
    for k,v:=range m.counters{if now.Sub(v.start)>=time.Minute{delete(m.counters,k)}}
    v,ok:=m.counters[key];if !ok{if len(m.counters)>=2048{return false};v.start=now}
    if v.count>=max{return false};v.count++;m.counters[key]=v;return true
}
func requestIP(r *http.Request)string{host,_,err:=net.SplitHostPort(r.RemoteAddr);if err!=nil{return r.RemoteAddr};return host}
func (s *Server) authRate(w http.ResponseWriter,r *http.Request,handle string)bool{
    if !s.members.allow("ip:"+requestIP(r),15)||!s.members.allow("handle:"+normalizeHandle(handle),8){jsonResponse(w,429,map[string]string{"error":"Too many attempts. Wait a minute."});return false}
    select{case s.members.hashes<-struct{}{}:return true;default:jsonResponse(w,429,map[string]string{"error":"Authentication is busy. Try again shortly."});return false}
}
func (s *Server) sessionCookie(w http.ResponseWriter,session string,maxAge int){http.SetCookie(w,&http.Cookie{Name:memberCookie,Value:session,Path:"/trust/members",HttpOnly:true,Secure:s.base.Scheme=="https",SameSite:http.SameSiteStrictMode,MaxAge:maxAge})}
// Authentication must occur under the server release/mutation gate. Logout and
// permission reduction are serialized with new reads in this single process.
func (s *Server) member(w http.ResponseWriter,r *http.Request)(Member,bool){
    c,err:=r.Cookie(memberCookie);if err==nil{var m Member;m,err=s.store.MemberFromSession(c.Value);if err==nil{return m,true}}
    if err!=nil&&!errors.Is(err,http.ErrNoCookie)&&!errors.Is(err,ErrNotFound){fail(w,err);return Member{},false}
    jsonResponse(w,401,map[string]string{"error":"Sign in to your member account."});return Member{},false
}
// MemberEntry serves the same application on the public /share and /rfid routes.
func (s *Server) MemberEntry(w http.ResponseWriter,r *http.Request){serveAsset(w,"members.html","text/html; charset=utf-8")}
func (s *Server) registerMembers(mux *http.ServeMux){
    entry:=s.MemberEntry
    mux.HandleFunc("GET /trust/members",entry)
    mux.HandleFunc("GET /trust/members/join/{token}",entry)
    mux.HandleFunc("GET /trust/members/tap/{tag}",entry)
    s.registerMemberTags(mux)
    s.registerDelegationLab(mux)
    mux.HandleFunc("GET /trust/members/assets/members.js",func(w http.ResponseWriter,r *http.Request){serveAsset(w,"members.js","text/javascript; charset=utf-8")})
    mux.HandleFunc("POST /trust/members/api/signup",s.memberSignup)
    mux.HandleFunc("POST /trust/members/api/login",s.memberLogin)
    mux.HandleFunc("POST /trust/members/api/logout",s.memberLogout)
    mux.HandleFunc("GET /trust/members/api/workspace",s.memberWorkspace)
    mux.HandleFunc("POST /trust/members/api/profile",s.memberProfile)
    mux.HandleFunc("POST /trust/members/api/invitations",s.memberInvitation)
    mux.HandleFunc("GET /trust/members/api/invitation/{token}",s.memberInvitationInfo)
    mux.HandleFunc("POST /trust/members/api/claim",s.memberClaim)
    mux.HandleFunc("POST /trust/members/api/connections/{id}/decision",s.memberDecision)
    mux.HandleFunc("POST /trust/members/api/connections/{id}/grant",s.memberGrant)
    mux.HandleFunc("GET /trust/members/api/incoming/{id}/card",s.memberCard)
    mux.HandleFunc("POST /trust/members/api/incoming/{id}/disconnect",s.memberDisconnect)
}
func (s *Server) memberSignup(w http.ResponseWriter,r *http.Request){s.memberAuthentication(w,r,true)}
func (s *Server) memberLogin(w http.ResponseWriter,r *http.Request){s.memberAuthentication(w,r,false)}
func (s *Server) memberAuthentication(w http.ResponseWriter,r *http.Request,signup bool){
    var b struct{Handle string `json:"handle"`;Password string `json:"password"`};if !s.decode(w,r,&b){return}
    if !validMemberPassword(b.Password)||!handlePattern.MatchString(normalizeHandle(b.Handle)){jsonResponse(w,400,map[string]string{"error":"Use a 3–32 character account handle and a passphrase of at least 12 characters (maximum 128 bytes)."});return}
    if !s.authRate(w,r,b.Handle){return};defer func(){<-s.members.hashes}()
    var m Member;var session string;var err error
    if signup{m,session,err=s.store.CreateMember(b.Handle,b.Password)}else{m,session,err=s.store.LoginMember(b.Handle,b.Password)}
    if errors.Is(err,ErrLogin){jsonResponse(w,401,map[string]string{"error":"Incorrect account handle or passphrase."});return}
    if errors.Is(err,ErrHandle){jsonResponse(w,409,map[string]string{"error":"That handle is unavailable."});return}
    if err!=nil{fail(w,err);return}
    // Rotate the browser session on successful sign-in; revoke prior session if any.
    s.gate.Lock();defer s.gate.Unlock()
    if c,err:=r.Cookie(memberCookie);err==nil{if c.Value!=session{if err=s.store.LogoutMember(c.Value);err!=nil{log.Printf("[TRUST] Failed to clear prior browser session: %T",err)}}}
    s.sessionCookie(w,session,int(memberSessionLifetime.Seconds()))
    status:=200;if signup{status=201};jsonResponse(w,status,m)
}
func (s *Server) memberLogout(w http.ResponseWriter,r *http.Request){
    var b struct{};if !s.decode(w,r,&b){return};s.gate.Lock();defer s.gate.Unlock()
    if c,err:=r.Cookie(memberCookie);err==nil{if err=s.store.LogoutMember(c.Value);err!=nil&&!errors.Is(err,ErrNotFound){fail(w,err);return}}
    s.sessionCookie(w,"",-1);jsonResponse(w,200,map[string]bool{"saved":true})
}
func (s *Server) memberWorkspace(w http.ResponseWriter,r *http.Request){
    s.gate.Lock();defer s.gate.Unlock();m,ok:=s.member(w,r);if !ok{return}
    p,err:=s.store.ProfileFor(m.ID);if err!=nil{fail(w,err);return};c,err:=s.store.ConnectionsFor(m.ID);if err!=nil{fail(w,err);return}
    in,err:=s.store.IncomingFor(m.ID);if err!=nil{fail(w,err);return};e,err:=s.store.ReplayFor(m.ID);if err!=nil{fail(w,err);return}
    tags,err:=s.store.MemberTags(m.ID);if err!=nil{fail(w,err);return}
    methods:=[]string{"pairing"};if s.mailer!=nil{methods=append(methods,"email")}
    jsonResponse(w,200,map[string]any{"member":m,"profile":p,"connections":c,"incoming":in,"events":e,"verification_methods":methods,"tags":tags})
}
func (s *Server) memberProfile(w http.ResponseWriter,r *http.Request){var p Profile;if !s.decode(w,r,&p){return};s.gate.Lock();defer s.gate.Unlock();m,ok:=s.member(w,r);if !ok{return};if err:=s.store.SaveProfileFor(m.ID,p);err!=nil{fail(w,err);return};jsonResponse(w,200,map[string]bool{"saved":true})}
func (s *Server) memberInvitation(w http.ResponseWriter,r *http.Request){
    var b struct{Fields []string `json:"fields"`;TTL int `json:"ttl_hours"`;Method string `json:"verification_method"`;Email string `json:"recipient_email"`};if !s.decode(w,r,&b){return}
    s.gate.Lock();m,ok:=s.member(w,r);if !ok{s.gate.Unlock();return}
    if b.Method!="pairing"&&b.Method!="email"{s.gate.Unlock();fail(w,ErrInvalid);return}
    if b.Method=="email"&&s.mailer==nil{s.gate.Unlock();jsonResponse(w,503,map[string]string{"error":"Email verification is unavailable until a mail provider is configured."});return}
    if !s.members.allow("invite:"+m.ID,10)||(b.Method=="email"&&!s.members.allow("email:"+m.ID,3)){s.gate.Unlock();jsonResponse(w,429,map[string]string{"error":"Invitation limit reached. Wait a minute."});return}
    id,secret,code,err:=s.store.NewIdentityInvitationFor(m.ID,b.Fields,b.TTL,b.Method,b.Email);s.gate.Unlock();if err!=nil{fail(w,err);return}
    if b.Method=="email"{if err=s.mailer.SendCode(strings.TrimSpace(b.Email),code);err!=nil{s.gate.Lock();_ = s.store.DecideFor(m.ID,id,"revoke");s.gate.Unlock();log.Printf("[TRUST] Member email delivery failed: %T",err);jsonResponse(w,503,map[string]string{"error":"Email could not be sent. Create a new invitation."});return}}
    href:=s.base.String()+"/trust/members/join/"+secret;out:=map[string]string{"id":id,"url":href,"verification_method":b.Method};if b.Method=="pairing"{out["pairing_code"]=groupCode(code)}
    png,err:=qr.GenerateInvitationQRCodeBase64(href);if err!=nil{out["warning"]="QR image unavailable; copy the invitation link."}else{out["qr"]="data:image/png;base64,"+png};jsonResponse(w,201,out)
}
func (s *Server) memberInvitationInfo(w http.ResponseWriter,r *http.Request){s.gate.Lock();defer s.gate.Unlock();m,ok:=s.member(w,r);if !ok{return};method,err:=s.store.MemberInvitationMethod(m.ID,r.PathValue("token"));if err!=nil{fail(w,err);return};jsonResponse(w,200,map[string]string{"verification_method":method})}
func (s *Server) memberClaim(w http.ResponseWriter,r *http.Request){var b struct{Token string `json:"token"`;Email string `json:"email"`;Code string `json:"code"`};if !s.decode(w,r,&b){return};s.gate.Lock();defer s.gate.Unlock();m,ok:=s.member(w,r);if !ok{return};id,err:=s.store.ClaimFor(m.ID,b.Token,b.Email,b.Code);if err!=nil{fail(w,err);return};jsonResponse(w,200,map[string]string{"id":id,"status":"pending"})}
func (s *Server) memberDecision(w http.ResponseWriter,r *http.Request){var b struct{Decision string `json:"decision"`};if !s.decode(w,r,&b){return};s.gate.Lock();defer s.gate.Unlock();m,ok:=s.member(w,r);if !ok{return};if err:=s.store.DecideFor(m.ID,r.PathValue("id"),b.Decision);err!=nil{fail(w,err);return};jsonResponse(w,200,map[string]bool{"saved":true})}
func (s *Server) memberGrant(w http.ResponseWriter,r *http.Request){var b struct{Expected int `json:"expected_version"`;Fields []string `json:"fields"`};if !s.decode(w,r,&b){return};s.gate.Lock();defer s.gate.Unlock();m,ok:=s.member(w,r);if !ok{return};if err:=s.store.NewGrantFor(m.ID,r.PathValue("id"),b.Expected,b.Fields);err!=nil{fail(w,err);return};jsonResponse(w,200,map[string]bool{"saved":true})}
func (s *Server) memberCard(w http.ResponseWriter,r *http.Request){s.gate.Lock();defer s.gate.Unlock();m,ok:=s.member(w,r);if !ok{return};out,err:=s.store.ReadMemberCard(m.ID,r.PathValue("id"),r.URL.Query()["field"]);if err!=nil{fail(w,err);return};jsonResponse(w,200,out)}
func (s *Server) memberDisconnect(w http.ResponseWriter,r *http.Request){var b struct{};if !s.decode(w,r,&b){return};s.gate.Lock();defer s.gate.Unlock();m,ok:=s.member(w,r);if !ok{return};if err:=s.store.DisconnectIncoming(m.ID,r.PathValue("id"));err!=nil{fail(w,err);return};jsonResponse(w,200,map[string]bool{"saved":true})}
