package trust

import (
    "encoding/json"
    "errors"
    "net/http"
    "net/http/httptest"
    "strings"
    "testing"
)

func TestInvitationProofs(t *testing.T) {
    s,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)};defer s.Close()
    if err=s.SaveProfile(Profile{"name":"Synthetic Owner","phone":"PRIVATE-FIELD"});err!=nil{t.Fatal(err)}
    id,secret,code,err:=s.NewIdentityInvitation([]string{"name","phone"},1,"pairing","");if err!=nil{t.Fatal(err)}
    if len(code)!=16||strings.Contains(secret,code){t.Fatal("proof must be independent of the QR token")}
    if method,err:=s.InvitationMethod(secret);err!=nil||method!="pairing"{t.Fatal("missing pairing method")}
    if _,err=s.Claim(secret,"Visitor","");!errors.Is(err,ErrProof){t.Fatal("missing code accepted")}
    if err=s.Decide(id,"approve");!errors.Is(err,ErrConflict){t.Fatal("approved before claim")}
    session,err:=s.ClaimWithProof(secret,"Visitor","",groupCode(code));if err!=nil{t.Fatal(err)}
    pending,err:=s.ReadCard(session,nil);if err!=nil||pending.Status!="pending"||len(pending.Fields)!=0{t.Fatal("proof bypassed owner approval")}
    if err=s.Decide(id,"approve");err!=nil{t.Fatal(err)}
    card,err:=s.ReadCard(session,nil);if err!=nil||card.Fields["phone"]!="PRIVATE-FIELD"{t.Fatal("approved pairing could not read allowed field")}
    rows,err:=s.Connections();if err!=nil{t.Fatal(err)};if len(rows)!=1||rows[0].VerificationMethod!="pairing"||rows[0].VerifiedAt==0{t.Fatal("pairing proof not represented in owner workspace")}
    var hash string;if err=s.db.QueryRow("SELECT code_hash FROM invitation_proofs WHERE connection_id=?",id).Scan(&hash);err!=nil||hash!=""{t.Fatal("consumed proof not erased")}
    if _,err=s.ClaimWithProof(secret,"Other","",code);!errors.Is(err,ErrNotFound){t.Fatal("replayed proof accepted")}
    _,secret,code,err=s.NewIdentityInvitation([]string{"name"},1,"pairing","");if err!=nil{t.Fatal(err)}
    for i:=0;i<5;i++{if _,err=s.ClaimWithProof(secret,"Other","","WRONG");!errors.Is(err,ErrProof){t.Fatal("wrong proof accepted")}}
    if _,err=s.ClaimWithProof(secret,"Other","",code);!errors.Is(err,ErrProof){t.Fatal("proof accepted after lockout")}
    emailID,secret,code,err:=s.NewIdentityInvitation([]string{"name"},1,"email","visitor@example.test");if err!=nil{t.Fatal(err)}
    if _,err=s.ClaimWithProof(secret,"Other","other@example.test",code);!errors.Is(err,ErrProof){t.Fatal("proof accepted for wrong mailbox")}
    if _,err=s.ClaimWithProof(secret,"Other","visitor@example.test",code);err!=nil{t.Fatal(err)}
    rows,err=s.Connections();if err!=nil{t.Fatal(err)};found:=false;for _,c:=range rows{if c.ID==emailID&&c.VerificationMethod=="email"&&c.VerifiedAt>0{found=true}};if !found{t.Fatal("email evidence missing")}
    expID,secret,code,err:=s.NewIdentityInvitation([]string{"name"},1,"pairing","");if err!=nil{t.Fatal(err)}
    if _,err=s.db.Exec("UPDATE connections SET invite_expires_at=0 WHERE id=?",expID);err!=nil{t.Fatal(err)}
    if _,err=s.ClaimWithProof(secret,"Other","",code);!errors.Is(err,ErrNotFound){t.Fatal("expired proof accepted")}
}

type captureMail struct { to,code string; fail bool }
func (m *captureMail) SendCode(to,code string) error {m.to=to;m.code=code;if m.fail{return errors.New("synthetic delivery failure")};return nil}

func TestEmailProofHTTPBoundaries(t *testing.T) {
    s,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)};defer s.Close()
    if err=s.SaveProfile(Profile{"name":"Synthetic Owner"});err!=nil{t.Fatal(err)}
    srv,err:=NewServer(s,"synthetic-test-password","https://trust.example.test");if err!=nil{t.Fatal(err)}
    mux:=http.NewServeMux();srv.Register(mux)
    req:=func(method,path,body string,owner bool)*httptest.ResponseRecorder{
        t.Helper();r:=httptest.NewRequest(method,path,strings.NewReader(body));if body!=""{r.Header.Set("Content-Type","application/json");r.Header.Set("X-Trust-Request","1")};if owner{r.SetBasicAuth("admin","synthetic-test-password")};w:=httptest.NewRecorder();mux.ServeHTTP(w,r);return w
    }
    body:=`{"fields":["name"],"ttl_hours":1,"verification_method":"email","recipient_email":"visitor@example.test"}`
    if w:=req("POST","/trust/api/invitations",body,true);w.Code!=503{t.Fatal("email enabled without delivery configuration")}
    // Configure the test-only mailer before constructing the serving mux.
    m:=&captureMail{};srv.SetVerificationMailer(m);mux=http.NewServeMux();srv.Register(mux)
    if w:=req("POST","/trust/api/invitations",body,false);w.Code!=401||m.code!=""{t.Fatal("anonymous request sent email")}
    w:=req("POST","/trust/api/invitations",body,true);if w.Code!=201||m.to!="visitor@example.test"||m.code==""{t.Fatal("email proof delivery failed")}
    var out map[string]string;if err=json.Unmarshal(w.Body.Bytes(),&out);err!=nil{t.Fatal(err)}
    if out["pairing_code"]!=""||strings.Contains(w.Body.String(),m.code)||strings.Contains(w.Body.String(),groupCode(m.code)){t.Fatal("email proof exposed to owner response")}
    token:=strings.TrimPrefix(out["url"],"https://trust.example.test/trust/invite/")
    w=req("GET","/trust/api/invitation/"+token,"",false);if w.Code!=200||strings.Contains(w.Body.String(),m.to)||strings.Contains(w.Body.String(),m.code){t.Fatal("public verification metadata exposed email or secret")}
    w=req("POST","/trust/api/claim",`{"token":"`+token+`","name":"Visitor","email":"visitor@example.test","code":"wrong"}`,false);if w.Code!=403||len(w.Result().Cookies())>0{t.Fatal("wrong proof issued session")}
    w=req("POST","/trust/api/claim",`{"token":"`+token+`","name":"Visitor","email":"visitor@example.test","code":"`+groupCode(m.code)+`"}`,false);if w.Code!=200||len(w.Result().Cookies())!=1{t.Fatal("mailbox proof did not issue pending session")}
    m.fail=true;w=req("POST","/trust/api/invitations",body,true);if w.Code!=503{t.Fatal("failed email delivery reported success")}
    rows,err:=s.Connections();if err!=nil{t.Fatal(err)};for _,c:=range rows{if c.Status=="invited"{t.Fatal("failed delivery left active invitation")}}
}
