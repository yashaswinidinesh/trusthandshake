package trust

import (
    "log"
    "net/http"
    "strings"

    "github.com/villatux/share-contact/internal/qr"
)

func (s *Server) tagURL(id string)string{return s.base.String()+"/trust/members/tap/"+id}
func (s *Server) registerMemberTags(mux *http.ServeMux){
    mux.HandleFunc("POST /trust/members/api/tags",s.memberTagCreate)
    mux.HandleFunc("GET /trust/members/api/tags/{tag}/descriptor",s.memberTagDescriptor)
    mux.HandleFunc("GET /trust/members/api/tags/{tag}/history",s.memberTagHistory)
    mux.HandleFunc("POST /trust/members/api/tags/{tag}/arm",s.memberTagArm)
    mux.HandleFunc("POST /trust/members/api/tags/{tag}/disable",s.memberTagDisable)
    mux.HandleFunc("GET /trust/members/api/tap/{tag}",s.memberTapInfo)
    mux.HandleFunc("POST /trust/members/api/tap/{tag}/claim",s.memberTapClaim)
}
func (s *Server) memberTagCreate(w http.ResponseWriter,r *http.Request){
    var body struct{Label string `json:"label"`};if !s.decode(w,r,&body){return}
    s.gate.Lock();defer s.gate.Unlock();m,ok:=s.member(w,r);if !ok{return}
    if !s.members.allow("tag:"+m.ID,5){jsonResponse(w,429,map[string]string{"error":"Tag creation limit reached. Wait a minute."});return}
    tag,err:=s.store.CreateMemberTag(m.ID,body.Label);if err!=nil{fail(w,err);return};jsonResponse(w,201,tag)
}
func (s *Server) memberTagDescriptor(w http.ResponseWriter,r *http.Request){
    s.gate.Lock();defer s.gate.Unlock();m,ok:=s.member(w,r);if !ok{return};id:=r.PathValue("tag")
    tags,err:=s.store.MemberTags(m.ID);if err!=nil{fail(w,err);return};owned:=false;for _,tag:=range tags{if tag.ID==id{owned=true;break}}
    if !owned{fail(w,ErrNotFound);return}
    href:=s.tagURL(id);out:=map[string]string{"id":id,"url":href};png,err:=qr.GenerateInvitationQRCodeBase64(href);if err!=nil{out["warning"]="QR image unavailable; use the URL."}else{out["qr"]="data:image/png;base64,"+png};jsonResponse(w,200,out)
}
func (s *Server) memberTagHistory(w http.ResponseWriter,r *http.Request){s.gate.Lock();defer s.gate.Unlock();m,ok:=s.member(w,r);if !ok{return};history,err:=s.store.MemberTagHistory(m.ID,r.PathValue("tag"));if err!=nil{fail(w,err);return};jsonResponse(w,200,history)}
func (s *Server) memberTagArm(w http.ResponseWriter,r *http.Request){
    var body struct{Fields []string `json:"fields"`;TTL int `json:"ttl_hours"`;Method string `json:"verification_method"`;Email string `json:"recipient_email"`};if !s.decode(w,r,&body){return}
    s.gate.Lock();m,ok:=s.member(w,r);if !ok{s.gate.Unlock();return}
    if body.Method!="pairing"&&body.Method!="email"{s.gate.Unlock();fail(w,ErrInvalid);return}
    if body.Method=="email"&&s.mailer==nil{s.gate.Unlock();jsonResponse(w,503,map[string]string{"error":"Email verification is unavailable until a mail provider is configured."});return}
    if !s.members.allow("invite:"+m.ID,10)||(body.Method=="email"&&!s.members.allow("email:"+m.ID,3)){s.gate.Unlock();jsonResponse(w,429,map[string]string{"error":"Invitation limit reached. Wait a minute."});return}
    tagID:=r.PathValue("tag");id,code,err:=s.store.ArmMemberTag(m.ID,tagID,body.Fields,body.TTL,body.Method,body.Email);s.gate.Unlock();if err!=nil{fail(w,err);return}
    if body.Method=="email"{if err=s.mailer.SendCode(strings.TrimSpace(body.Email),code);err!=nil{s.gate.Lock();revokeErr:=s.store.DecideFor(m.ID,id,"revoke");s.gate.Unlock();if revokeErr!=nil{log.Printf("[TRUST] Could not revoke failed tag email handout: %T",revokeErr)};log.Printf("[TRUST] Tag email delivery failed: %T",err);jsonResponse(w,503,map[string]string{"error":"Email delivery failed. Arm the tag again with a new handout."});return}}
    out:=map[string]string{"id":id,"tag_id":tagID,"url":s.tagURL(tagID),"verification_method":body.Method};if body.Method=="pairing"{out["pairing_code"]=groupCode(code)};jsonResponse(w,201,out)
}
func (s *Server) memberTagDisable(w http.ResponseWriter,r *http.Request){var body struct{RevokeAll bool `json:"revoke_all"`};if !s.decode(w,r,&body){return};s.gate.Lock();defer s.gate.Unlock();m,ok:=s.member(w,r);if !ok{return};if err:=s.store.DisableMemberTag(m.ID,r.PathValue("tag"),body.RevokeAll);err!=nil{fail(w,err);return};jsonResponse(w,200,map[string]bool{"saved":true})}
func (s *Server) memberTapInfo(w http.ResponseWriter,r *http.Request){s.gate.Lock();defer s.gate.Unlock();m,ok:=s.member(w,r);if !ok{return};info,err:=s.store.MemberTapInvitation(m.ID,r.PathValue("tag"));if err!=nil{fail(w,err);return};jsonResponse(w,200,info)}
func (s *Server) memberTapClaim(w http.ResponseWriter,r *http.Request){
    var body struct{HandoutID string `json:"handout_id"`;Email string `json:"email"`;Code string `json:"code"`};if !s.decode(w,r,&body){return}
    s.gate.Lock();defer s.gate.Unlock();m,ok:=s.member(w,r);if !ok{return}
    id,err:=s.store.ClaimMemberTag(m.ID,r.PathValue("tag"),body.HandoutID,body.Email,body.Code);if err!=nil{fail(w,err);return};jsonResponse(w,200,map[string]string{"id":id,"status":"pending"})
}
