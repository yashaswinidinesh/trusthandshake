package trust

import (
    "bytes"
    "encoding/base64"
    "encoding/json"
    "errors"
    "image/png"
    "net/http"
    "net/http/httptest"
    "strings"
    "testing"

    "github.com/makiuchi-d/gozxing"
    qrdecoder "github.com/makiuchi-d/gozxing/qrcode"
)

func TestMemberTagLifecycle(t *testing.T){
    s,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)};defer s.Close()
    a,_,err:=s.CreateMember("alex","synthetic-password-alex");if err!=nil{t.Fatal(err)}
    b,_,err:=s.CreateMember("sam","synthetic-password-sam");if err!=nil{t.Fatal(err)}
    c,_,err:=s.CreateMember("taylor","synthetic-password-taylor");if err!=nil{t.Fatal(err)}
    if err=s.SaveProfileFor(a.ID,Profile{"name":"Alex Test","phone":"TAG-PROTECTED-PHONE"});err!=nil{t.Fatal(err)}
    tag,err:=s.CreateMemberTag(a.ID,"Conference badge");if err!=nil{t.Fatal(err)};if tag.ID==""||tag.Enabled{t.Fatal("new tag must start disabled")}
    if tags,err:=s.MemberTags(b.ID);err!=nil||len(tags)!=0{t.Fatal("other member sees tag inventory")}
    if _,err=s.MemberTagHistory(b.ID,tag.ID);!errors.Is(err,ErrNotFound){t.Fatal("other member sees tag history")}
    if _,_,err=s.ArmMemberTag(b.ID,tag.ID,[]string{"name"},1,"pairing","");!errors.Is(err,ErrNotFound){t.Fatal("foreign account armed tag")}
    if err=s.DisableMemberTag(b.ID,tag.ID,true);!errors.Is(err,ErrNotFound){t.Fatal("foreign account disabled tag")}
    if _,err=s.MemberTapInvitation(b.ID,tag.ID);!errors.Is(err,ErrNotFound){t.Fatal("disabled tag leaked an invitation")}
    id1,code1,err:=s.ArmMemberTag(a.ID,tag.ID,[]string{"name","phone"},1,"pairing","");if err!=nil{t.Fatal(err)}
    info,err:=s.MemberTapInvitation(b.ID,tag.ID);if err!=nil||info.HandoutID!=id1||info.Method!="pairing"{t.Fatal("tag not ready")}
    if _,err=s.MemberTapInvitation(a.ID,tag.ID);!errors.Is(err,ErrNotFound){t.Fatal("owner can claim own tag")}
    // Re-arm uses the same physical URL, but revokes the previous unclaimed handout.
    id2,code2,err:=s.ArmMemberTag(a.ID,tag.ID,[]string{"name","phone"},1,"pairing","");if err!=nil{t.Fatal(err)}
    if id1==id2||code1==code2{t.Fatal("handout rotation did not create fresh proof")}
    if _,err=s.ClaimMemberTag(b.ID,tag.ID,id1,"",code1);!errors.Is(err,ErrNotFound){t.Fatal("stale handout was accepted")}
    var failed int;if err=s.db.QueryRow("SELECT failed_attempts FROM invitation_proofs WHERE connection_id=?",id2).Scan(&failed);err!=nil||failed!=0{t.Fatal("stale request consumed the replacement proof attempts")}
    if _,err=s.ClaimMemberTag(b.ID,tag.ID,id2,"","wrong");!errors.Is(err,ErrProof){t.Fatal("wrong tag proof accepted")}
    claimed,err:=s.ClaimMemberTag(b.ID,tag.ID,id2,"",code2);if err!=nil||claimed!=id2{t.Fatal("verified tap failed")}
    if _,err=s.MemberTapInvitation(c.ID,tag.ID);!errors.Is(err,ErrNotFound){t.Fatal("single-use tap remained open")}
    if _,err=s.ClaimMemberTag(c.ID,tag.ID,id2,"",code2);!errors.Is(err,ErrNotFound){t.Fatal("tag proof replay accepted")}
    card,err:=s.ReadMemberCard(b.ID,id2,nil);if err!=nil||len(card.Fields)!=0{t.Fatal("tap bypassed owner approval")}
    if err=s.DecideFor(a.ID,id2,"approve");err!=nil{t.Fatal(err)}
    card,err=s.ReadMemberCard(b.ID,id2,nil);if err!=nil||card.Fields["phone"]!="TAG-PROTECTED-PHONE"{t.Fatal("approved tag handout missing scoped fields")}
    if _,err=s.ReadMemberCard(c.ID,id2,nil);!errors.Is(err,ErrNotFound){t.Fatal("other member read claimed handout")}
    if err=s.NewGrantFor(a.ID,id2,1,[]string{"name"});err!=nil{t.Fatal(err)}
    card,err=s.ReadMemberCard(b.ID,id2,nil);if err!=nil||card.Version!=2||card.Fields["phone"]!=""{t.Fatal("tag grant reduction failed")}
    events,err:=s.ReplayFor(a.ID);if err!=nil{t.Fatal(err)};found:=false;for _,e:=range events{if e.ConnectionID==id2&&e.Field=="phone"&&e.Decision=="allow"&&e.CurrentDecision=="deny"{found=true}};if !found{t.Fatal("tag permission replay missing")}
    id3,code3,err:=s.ArmMemberTag(a.ID,tag.ID,[]string{"name"},1,"email","taylor@example.test");if err!=nil{t.Fatal(err)}
    if _,err=s.ClaimMemberTag(c.ID,tag.ID,id3,"other@example.test",code3);!errors.Is(err,ErrProof){t.Fatal("wrong mailbox accepted")}
    if _,err=s.ClaimMemberTag(c.ID,tag.ID,id3,"taylor@example.test",code3);err!=nil{t.Fatal(err)}
    if err=s.DecideFor(a.ID,id3,"approve");err!=nil{t.Fatal(err)}
    // Disabling tap intake does not silently undo already claimed grants.
    if err=s.DisableMemberTag(a.ID,tag.ID,false);err!=nil{t.Fatal(err)}
    if _,err=s.MemberTapInvitation(c.ID,tag.ID);!errors.Is(err,ErrNotFound){t.Fatal("disabled tag still active")}
    card,err=s.ReadMemberCard(c.ID,id3,nil);if err!=nil||card.Status!="active"{t.Fatal("disable silently revoked a claimed grant")}
    if err=s.DisableMemberTag(a.ID,tag.ID,true);err!=nil{t.Fatal(err)}
    for _,v:=range []struct{member,id string}{{b.ID,id2},{c.ID,id3}}{card,err=s.ReadMemberCard(v.member,v.id,nil);if err!=nil||card.Status!="revoked"||len(card.Fields)!=0{t.Fatal("tag-wide revocation failed")}}
    // A stable URL can be rearmed without resurrecting already revoked grants.
    id4,_,err:=s.ArmMemberTag(a.ID,tag.ID,[]string{"name"},1,"pairing","");if err!=nil{t.Fatal(err)}
    if _,err=s.db.Exec("UPDATE connections SET invite_expires_at=0 WHERE id=?",id4);err!=nil{t.Fatal(err)}
    if _,err=s.MemberTapInvitation(b.ID,tag.ID);!errors.Is(err,ErrNotFound){t.Fatal("expired handout exposed")}
    history,err:=s.MemberTagHistory(a.ID,tag.ID);if err!=nil||len(history)!=4{t.Fatal("tag history did not retain all handouts")}
    // A legacy direct invitation remains independent of tag-wide operations.
    direct,secret,directCode,err:=s.NewIdentityInvitationFor(a.ID,[]string{"name"},1,"pairing","");if err!=nil{t.Fatal(err)};if _,err=s.ClaimFor(b.ID,secret,"",directCode);err!=nil{t.Fatal(err)};if err=s.DecideFor(a.ID,direct,"approve");err!=nil{t.Fatal(err)}
    if err=s.DisableMemberTag(a.ID,tag.ID,true);err!=nil{t.Fatal(err)};card,err=s.ReadMemberCard(b.ID,direct,nil);if err!=nil||card.Status!="active"{t.Fatal("tag-wide revocation affected unrelated connection")}
}

func TestMemberTagHTTPBoundariesAndQR(t *testing.T){
    s,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)};defer s.Close();srv,err:=NewServer(s,"synthetic-admin-password","https://trust.example.test");if err!=nil{t.Fatal(err)};srv.EnableMembers();mux:=http.NewServeMux();srv.Register(mux)
    a,as,err:=s.CreateMember("alex","synthetic-password-alex");if err!=nil{t.Fatal(err)};_,bs,err:=s.CreateMember("sam","synthetic-password-sam");if err!=nil{t.Fatal(err)};if err=s.SaveProfileFor(a.ID,Profile{"name":"Alex Test","phone":"TAG-PRIVATE-PHONE"});err!=nil{t.Fatal(err)}
    req:=func(method,path,body,session string)*httptest.ResponseRecorder{t.Helper();r:=httptest.NewRequest(method,path,strings.NewReader(body));if session!=""{r.AddCookie(&http.Cookie{Name:memberCookie,Value:session})};if body!=""{r.Header.Set("Content-Type","application/json");r.Header.Set("X-Trust-Request","1")};w:=httptest.NewRecorder();mux.ServeHTTP(w,r);return w}
    const base="/trust/members/api/"
    w:=req("POST",base+"tags",`{"label":"Demo badge"}`,as);if w.Code!=201{t.Fatal("create tag failed")};var tag MemberTag;if err=json.Unmarshal(w.Body.Bytes(),&tag);err!=nil{t.Fatal(err)}
    w=req("GET",base+"tags/"+tag.ID+"/descriptor","",bs);if w.Code!=404{t.Fatal("foreign tag descriptor readable")}
    w=req("GET",base+"tags/"+tag.ID+"/descriptor","",as);if w.Code!=200{t.Fatal("descriptor failed")};var descriptor map[string]string;if err=json.Unmarshal(w.Body.Bytes(),&descriptor);err!=nil{t.Fatal(err)}
    raw,err:=base64.StdEncoding.DecodeString(strings.TrimPrefix(descriptor["qr"],"data:image/png;base64,"));if err!=nil{t.Fatal(err)};im,err:=png.Decode(bytes.NewReader(raw));if err!=nil{t.Fatal(err)};bitmap,err:=gozxing.NewBinaryBitmapFromImage(im);if err!=nil{t.Fatal(err)};decoded,err:=qrdecoder.NewQRCodeReader().Decode(bitmap,nil);if err!=nil{t.Fatal(err)}
    if decoded.GetText()!=descriptor["url"]||descriptor["url"]!="https://trust.example.test/trust/members/tap/"+tag.ID||strings.Contains(decoded.GetText(),"TAG-PRIVATE-PHONE"){t.Fatal("tag QR is not a stable opaque URL")}
    w=req("GET","/trust/members/tap/"+tag.ID,"","");if w.Code!=200||strings.Contains(w.Body.String(),"TAG-PRIVATE-PHONE"){t.Fatal("tap landing disclosed data")}
    w=req("GET",base+"tap/"+tag.ID,"","");if w.Code!=401{t.Fatal("anonymous tap metadata accessible")}
    w=req("POST",base+"tags/"+tag.ID+"/arm",`{"fields":["name","phone"],"ttl_hours":1,"verification_method":"pairing","recipient_email":""}`,as);if w.Code!=201{t.Fatalf("arm tag: %d",w.Code)};var arm map[string]string;if err=json.Unmarshal(w.Body.Bytes(),&arm);err!=nil{t.Fatal(err)};if arm["url"]!=descriptor["url"]||strings.Contains(arm["url"],arm["pairing_code"]){t.Fatal("arm changed physical tag URL or exposed code")}
    w=req("GET",base+"tap/"+tag.ID,"",bs);if w.Code!=200||strings.Contains(w.Body.String(),arm["pairing_code"])||strings.Contains(w.Body.String(),"TAG-PRIVATE-PHONE"){t.Fatal("tap metadata leaked data")}
    body:=`{"handout_id":"`+arm["id"]+`","email":"","code":"`+arm["pairing_code"]+`"}`
    w=req("POST",base+"tap/"+tag.ID+"/claim",body,bs);if w.Code!=200{t.Fatal("verified HTTP tap failed")}
    w=req("GET",base+"incoming/"+arm["id"]+"/card","",bs);if w.Code!=200||strings.Contains(w.Body.String(),"TAG-PRIVATE-PHONE"){t.Fatal("pending card leaked")}
    w=req("POST",base+"connections/"+arm["id"]+"/decision",`{"decision":"approve"}`,as);if w.Code!=200{t.Fatal("owner approval failed")}
    w=req("GET",base+"incoming/"+arm["id"]+"/card","",bs);if w.Code!=200||!strings.Contains(w.Body.String(),"TAG-PRIVATE-PHONE"){t.Fatal("approved card missing")}
    w=req("POST",base+"tags/"+tag.ID+"/disable",`{"revoke_all":true}`,as);if w.Code!=200{t.Fatal("disable and revoke failed")}
    w=req("GET",base+"incoming/"+arm["id"]+"/card","",bs);if w.Code!=200||strings.Contains(w.Body.String(),"TAG-PRIVATE-PHONE"){t.Fatal("revoked tag card leaked")}
    t.Log("stable QR link, authenticated tap, single claim, approval and tag-wide revocation passed")
}
