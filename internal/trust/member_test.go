package trust

import (
    "encoding/json"
    "errors"
    "net/http"
    "net/http/httptest"
    "strings"
    "testing"
    "time"
)

func TestMemberIsolationAndVersionedExchange(t *testing.T){
    s,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)};defer s.Close()
    a,as,err:=s.CreateMember("alex","synthetic-passphrase-a");if err!=nil{t.Fatal(err)}
    b,_,err:=s.CreateMember("sam","synthetic-passphrase-b");if err!=nil{t.Fatal(err)}
    c,_,err:=s.CreateMember("taylor","synthetic-passphrase-c");if err!=nil{t.Fatal(err)}
    if _,_,err=s.CreateMember("ALEX","another-passphrase");!errors.Is(err,ErrHandle){t.Fatal("duplicate handle accepted")}
    if _,_,err=s.LoginMember("alex","incorrect-passphrase");!errors.Is(err,ErrLogin){t.Fatal("incorrect password accepted")}
    logged,session,err:=s.LoginMember("alex","synthetic-passphrase-a");if err!=nil||logged.ID!=a.ID||session==as{t.Fatal("login did not issue a fresh session")}
    if err=s.LogoutMember(session);err!=nil{t.Fatal(err)};if _,err=s.MemberFromSession(session);!errors.Is(err,ErrNotFound){t.Fatal("logout did not invalidate session")}
    if _,err=s.MemberFromSession(as);err!=nil{t.Fatal("logout invalidated a different device")}
    if err=s.SaveProfile(Profile{"name":"Legacy Owner","email":"legacy@example.test"});err!=nil{t.Fatal(err)}
    if err=s.SaveProfileFor(a.ID,Profile{"name":"Alex Test","phone":"PRIVATE-A-PHONE","research":"NEVER-GRANTED"});err!=nil{t.Fatal(err)}
    if err=s.SaveProfileFor(b.ID,Profile{"name":"Sam Test","phone":"PRIVATE-B-PHONE"});err!=nil{t.Fatal(err)}
    p,err:=s.ProfileFor(b.ID);if err!=nil||p["phone"]!="PRIVATE-B-PHONE"{t.Fatal("member profiles are not independent")}
    // Each account can create a grant; shared data is directed, never reciprocal by default.
    id,secret,code,err:=s.NewIdentityInvitationFor(a.ID,[]string{"name","phone"},1,"pairing","");if err!=nil{t.Fatal(err)}
    if _,err=s.ClaimWithProof(secret,"Legacy Visitor","",code);!errors.Is(err,ErrNotFound){t.Fatal("legacy guest claimed member invitation")}
    if _,err=s.ClaimFor(a.ID,secret,"",code);!errors.Is(err,ErrNotFound){t.Fatal("self-connection accepted")}
    if _,err=s.ClaimFor(b.ID,secret,"","incorrect");!errors.Is(err,ErrProof){t.Fatal("bad code accepted")}
    claimed,err:=s.ClaimFor(b.ID,secret,"",code);if err!=nil||claimed!=id{t.Fatal("account claim failed")}
    if _,err=s.ClaimFor(c.ID,secret,"",code);!errors.Is(err,ErrNotFound){t.Fatal("replayed invitation")}
    if card,err:=s.ReadMemberCard(b.ID,id,nil);err!=nil||len(card.Fields)!=0||card.Status!="pending"{t.Fatal("preapproval data disclosure")}
    if _,err=s.ReadMemberCard(c.ID,id,nil);!errors.Is(err,ErrNotFound){t.Fatal("third account read incoming card")}
    if err=s.DecideFor(b.ID,id,"approve");!errors.Is(err,ErrConflict){t.Fatal("recipient approved own request")}
    if err=s.Decide(id,"approve");!errors.Is(err,ErrConflict){t.Fatal("legacy admin mutated member grant")}
    if err=s.DecideFor(a.ID,id,"approve");err!=nil{t.Fatal(err)}
    card,err:=s.ReadMemberCard(b.ID,id,nil);if err!=nil||card.Fields["phone"]!="PRIVATE-A-PHONE"||card.Fields["research"]!=""{t.Fatal("incorrect member card scope")}
    if err=s.NewGrantFor(c.ID,id,1,[]string{"name"});!errors.Is(err,ErrNotFound){t.Fatal("third account altered grant")}
    if err=s.NewGrant(id,1,[]string{"name"});!errors.Is(err,ErrNotFound){t.Fatal("legacy admin edited member grant")}
    if err=s.NewGrantFor(a.ID,id,1,[]string{"name"});err!=nil{t.Fatal(err)}
    card,err=s.ReadMemberCard(b.ID,id,nil);if err!=nil||card.Version!=2||card.Fields["phone"]!=""{t.Fatal("member reduction failed")}
    events,err:=s.ReplayFor(a.ID);if err!=nil{t.Fatal(err)};found:=false;for _,e:=range events{if e.Field=="phone"&&e.Version==1&&e.Decision=="allow"&&e.CurrentDecision=="deny"{found=true}};if !found{t.Fatal("member replay missing historical allow")}
    for _,account:=range []string{"",b.ID,c.ID}{if events,err:=s.ReplayFor(account);err!=nil||len(events)!=0{t.Fatal("foreign replay disclosed")};if outgoing,err:=s.ConnectionsFor(account);err!=nil||len(outgoing)!=0{t.Fatal("foreign outgoing list disclosed")}}
    if list,err:=s.IncomingFor(b.ID);err!=nil||len(list)!=1||list[0].OwnerHandle!="alex"{t.Fatal("recipient incoming list missing")}
    if list,err:=s.IncomingFor(c.ID);err!=nil||len(list)!=0{t.Fatal("third account saw incoming connection")}
    if err=s.DisconnectIncoming(c.ID,id);!errors.Is(err,ErrNotFound){t.Fatal("third account disconnected connection")}
    if err=s.DisconnectIncoming(b.ID,id);err!=nil{t.Fatal(err)};card,err=s.ReadMemberCard(b.ID,id,nil);if err!=nil||card.Status!="revoked"||len(card.Fields)!=0{t.Fatal("disconnect did not stop new reads")}
    // Opposite direction uses B's profile independently.
    other,sec,cod,err:=s.NewIdentityInvitationFor(b.ID,[]string{"phone"},1,"email","alex@example.test");if err!=nil{t.Fatal(err)}
    if _,err=s.ClaimFor(a.ID,sec,"wrong@example.test",cod);!errors.Is(err,ErrProof){t.Fatal("wrong mailbox proof accepted")}
    if _,err=s.ClaimFor(a.ID,sec,"alex@example.test",cod);err!=nil{t.Fatal(err)};if err=s.DecideFor(b.ID,other,"approve");err!=nil{t.Fatal(err)}
    card,err=s.ReadMemberCard(a.ID,other,nil);if err!=nil||card.Fields["phone"]!="PRIVATE-B-PHONE"||card.Fields["name"]!=""{t.Fatal("reciprocal card not independently scoped")}
    // Original legacy storage remains independent and usable.
    _,legacySecret,err:=s.NewInvitation([]string{"email"},1);if err!=nil{t.Fatal(err)};if _,err=s.ClaimFor(a.ID,legacySecret,"","");!errors.Is(err,ErrNotFound){t.Fatal("member claimed legacy invitation")}
    if _,err=s.Claim(legacySecret,"Legacy Visitor","");err!=nil{t.Fatal(err)}
    if _,err=s.db.Exec("UPDATE member_sessions SET expires_at=? WHERE session_hash=?",time.Now().Unix()-1,digest(as));err!=nil{t.Fatal(err)};if _,err=s.MemberFromSession(as);!errors.Is(err,ErrNotFound){t.Fatal("expired session accepted")}
}
func TestMemberHTTPAuthentication(t *testing.T){
    s,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)};defer s.Close();srv,err:=NewServer(s,"synthetic-admin-password","https://trust.example.test");if err!=nil{t.Fatal(err)};srv.EnableMembers();mux:=http.NewServeMux();srv.Register(mux)
    req:=func(method,path,body string,cookie *http.Cookie,header bool)*httptest.ResponseRecorder{t.Helper();r:=httptest.NewRequest(method,path,strings.NewReader(body));if cookie!=nil{r.AddCookie(cookie)};if body!=""{r.Header.Set("Content-Type","application/json");if header{r.Header.Set("X-Trust-Request","1")}};w:=httptest.NewRecorder();mux.ServeHTTP(w,r);return w}
    const base="/trust/members/api/"
    if w:=req("GET",base+"workspace","",nil,false);w.Code!=401{t.Fatal("anonymous member workspace accessible")}
    if w:=req("POST",base+"signup",`{"handle":"alex","password":"synthetic-passphrase"}`,nil,false);w.Code!=403{t.Fatal("mutation permitted without request header")}
    w:=req("POST",base+"signup",`{"handle":"alex","password":"synthetic-passphrase"}`,nil,true);if w.Code!=201{t.Fatalf("signup failed: %d",w.Code)};cookies:=w.Result().Cookies();if len(cookies)!=1||cookies[0].Name!=memberCookie||!cookies[0].HttpOnly||!cookies[0].Secure||cookies[0].SameSite!=http.SameSiteStrictMode{t.Fatal("member session not safely scoped")};a:=cookies[0]
    w=req("POST",base+"profile",`{"name":"Alex","phone":"TEST-PRIVATE-A"}`,a,true);if w.Code!=200{t.Fatal("member profile write failed")}
    w=req("POST",base+"signup",`{"handle":"sam","password":"synthetic-passphrase-two"}`,nil,true);if w.Code!=201{t.Fatal("second signup failed")};b:=w.Result().Cookies()[0]
    w=req("GET",base+"workspace","",b,false);if w.Code!=200||strings.Contains(w.Body.String(),"TEST-PRIVATE-A"){t.Fatal("cross-account profile disclosure")}
    w=req("POST",base+"invitations",`{"fields":["name"],"ttl_hours":1,"verification_method":"pairing","recipient_email":""}`,a,true);if w.Code!=201{t.Fatalf("invite failed: %d",w.Code)};var inv map[string]string;if err=json.Unmarshal(w.Body.Bytes(),&inv);err!=nil{t.Fatal(err)}
    if !strings.HasPrefix(inv["url"],"https://trust.example.test/trust/members/join/")||strings.Contains(inv["url"],inv["pairing_code"]){t.Fatal("QR URL exposed proof or wrong route")}
    token:=strings.TrimPrefix(inv["url"],"https://trust.example.test/trust/members/join/")
    claim:=`{"token":"`+token+`","code":"`+inv["pairing_code"]+`","email":""}`
    if w=req("POST",base+"claim",claim,b,true);w.Code!=200{t.Fatal("member claim failed")}
    if w=req("POST",base+"connections/"+inv["id"]+"/decision",`{"decision":"approve"}`,b,true);w.Code!=409{t.Fatal("recipient approved from API")}
    if w=req("POST",base+"connections/"+inv["id"]+"/decision",`{"decision":"approve"}`,a,true);w.Code!=200{t.Fatal("owner approval failed")}
    if w=req("GET",base+"incoming/"+inv["id"]+"/card","",b,false);w.Code!=200||strings.Contains(w.Body.String(),"TEST-PRIVATE-A"){t.Fatal("member read exceeded scope")}
    if w=req("GET",base+"incoming/"+inv["id"]+"/card","",a,false);w.Code!=404{t.Fatal("owner could impersonate recipient")}
    if w=req("POST",base+"logout",`{}`,b,true);w.Code!=200{t.Fatal("logout failed")};if w=req("GET",base+"workspace","",b,false);w.Code!=401{t.Fatal("stale session accepted")}
    if w=req("GET","/trust/api/workspace","",a,false);w.Code!=401{t.Fatal("member session granted legacy admin access")}
}
