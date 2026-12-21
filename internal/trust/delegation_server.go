package trust

import (
 "context"
 "log"
 "net/http"
 "os"
 "strings"
 "time"

 "github.com/villatux/share-contact/internal/delegation"
)

type delegationLab struct {
 model delegation.Model
 liveHandles map[string]bool
 busy chan struct{}
}

func(s *Server) registerDelegationLab(mux *http.ServeMux){
 s.registerDelegationDemo(mux)
 mux.HandleFunc("POST /trust/members/api/lab/profile-preview",s.memberDelegationPreview)
 lab:=&delegationLab{liveHandles:map[string]bool{},busy:make(chan struct{},1)}
 m,err:=delegation.FromEnv()
 if err!=nil{log.Printf("[TRUST] Local delegation model configuration invalid; fixture mode remains available")}else if m!=nil{lab.model=m}
 for _,handle:=range strings.Split(os.Getenv("TRUST_LAB_LIVE_HANDLES"),","){if h:=normalizeHandle(handle);h!=""{lab.liveHandles[h]=true}}
 mux.HandleFunc("GET /trust/members/assets/delegation.js",func(w http.ResponseWriter,r *http.Request){serveAsset(w,"delegation.js","text/javascript; charset=utf-8")})
 mux.HandleFunc("GET /trust/members/api/lab/status",func(w http.ResponseWriter,r *http.Request){
  s.gate.Lock();defer s.gate.Unlock();m,ok:=s.member(w,r);if !ok{return}
  enabled:=lab.model!=nil&&lab.liveHandles[m.Handle]
  model:="";if enabled{model=lab.model.Name()}
  connections,err:=s.store.labConnections(m.ID);if err!=nil{fail(w,err);return}
  jsonResponse(w,200,map[string]any{"scenarios":delegation.Scenarios(),"live_enabled":enabled,"model":model,"connections":connections})
 })
 mux.HandleFunc("POST /trust/members/api/lab/run",func(w http.ResponseWriter,r *http.Request){
  var b struct{Scenario string `json:"scenario"`;Mode string `json:"mode"`;Policy string `json:"policy"`;Source string `json:"source_connection"`;Destination string `json:"destination_connection"`}
  if !s.decode(w,r,&b){return}
  s.gate.Lock();member,ok:=s.member(w,r);s.gate.Unlock();if !ok{return}
  var load delegation.PolicyLoader
  if b.Policy=="member-grants"{
   if b.Scenario=="all"{fail(w,ErrInvalid);return}
   c,err:=r.Cookie(memberCookie);if err!=nil{fail(w,ErrNotFound);return}
   load=func()(delegation.Grant,delegation.Grant,error){
    s.gate.Lock();defer s.gate.Unlock()
    current,err:=s.store.MemberFromSession(c.Value)
    if err!=nil||current.ID!=member.ID{return delegation.Grant{},delegation.Grant{},ErrNotFound}
    return s.store.labGrantPair(member.ID,b.Source,b.Destination)
   }
   if _,_,err:=load();err!=nil{fail(w,err);return}
  }else if b.Policy!=""&&b.Policy!="scripted"{fail(w,ErrInvalid);return}
  var provider delegation.Model
  if b.Mode=="local-model"{
   if lab.model==nil||!lab.liveHandles[member.Handle]{jsonResponse(w,403,map[string]string{"error":"No local model authorized for this account."});return}
   if b.Scenario=="all"{fail(w,ErrInvalid);return}
   if !s.members.allow("lab-live:"+member.ID,2){jsonResponse(w,429,map[string]string{"error":"Local model run limit reached. Wait a minute."});return}
   select{case lab.busy<-struct{}{}:defer func(){<-lab.busy}();default:jsonResponse(w,429,map[string]string{"error":"Local model busy."});return}
   provider=lab.model
  }else if b.Mode!="fixture"{fail(w,ErrInvalid);return}
  if !s.members.allow("lab:"+member.ID,12){jsonResponse(w,429,map[string]string{"error":"Lab run limit reached. Wait a minute."});return}
  ctx,cancel:=context.WithTimeout(r.Context(),5*time.Minute);defer cancel()
  ids:=[]string{b.Scenario}
  found:=false
  for _,sc:=range delegation.Scenarios(){if sc.ID==b.Scenario{found=true}}
  if b.Scenario=="all"{ids=nil;for _,sc:=range delegation.Scenarios(){ids=append(ids,sc.ID)}}else if !found{fail(w,ErrInvalid);return}
  runs:=[]delegation.Run{}
  for _,id:=range ids{
   run,err:=delegation.ExecuteWithPolicy(ctx,id,provider,load)
   if err!=nil{log.Printf("[TRUST] Delegation run failed: %T",err);jsonResponse(w,503,map[string]string{"error":"Experiment failed; no complete result was recorded. Check local model availability and try again."});return}
   runs=append(runs,run)
  }
  s.gate.Lock();defer s.gate.Unlock();current,ok:=s.member(w,r);if !ok{return};if current.ID!=member.ID{fail(w,ErrNotFound);return}
  jsonResponse(w,200,map[string]any{"runs":runs})
 })
}
