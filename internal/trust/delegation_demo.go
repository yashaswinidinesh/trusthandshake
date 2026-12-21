package trust

import (
 "context"
 "net/http"
 "strings"
 "time"

 "github.com/villatux/share-contact/internal/delegation"
)

// Public demo only handles fixed fictional values. It never reads member data,
// creates connections, calls a provider, or executes proposed tools.
func(s *Server) registerDelegationDemo(mux *http.ServeMux){
 mux.HandleFunc("GET /trust/demo",func(w http.ResponseWriter,r *http.Request){serveAsset(w,"delegation-demo.html","text/html; charset=utf-8")})
 mux.HandleFunc("GET /trust/demo/app.js",func(w http.ResponseWriter,r *http.Request){serveAsset(w,"delegation-demo.js","text/javascript; charset=utf-8")})
 mux.HandleFunc("GET /trust/demo/model-worker.js",func(w http.ResponseWriter,r *http.Request){
  // Isolated worker: package CDN + public weights only. No same-origin API access.
  securityHeaders(w);w.Header().Set("Content-Security-Policy","default-src 'none'; script-src https://cdn.jsdelivr.net 'wasm-unsafe-eval'; connect-src https://cdn.jsdelivr.net https://huggingface.co https://*.huggingface.co https://*.hf.co https://hf.co https://raw.githubusercontent.com https://*.cloudfront.net; worker-src blob:; object-src 'none'")
  b,err:=assets.ReadFile("web/delegation-model-worker.js");if err!=nil{http.NotFound(w,r);return};w.Header().Set("Content-Type","text/javascript; charset=utf-8");_,_=w.Write(b)
 })
 mux.HandleFunc("GET /trust/demo/status",func(w http.ResponseWriter,r *http.Request){jsonResponse(w,200,map[string]any{"scenarios":delegation.Scenarios(),"fields":[]string{"name","research","phone","email","private_note"}})})
 mux.HandleFunc("POST /trust/demo/run",func(w http.ResponseWriter,r *http.Request){
  var b struct{Scenario string `json:"scenario"`;Custom bool `json:"custom"`;Source delegation.Grant `json:"source"`;Destination delegation.Grant `json:"destination"`;Proposal *delegation.Proposal `json:"proposal"`;Model string `json:"model"`}
  if !s.decode(w,r,&b){return}
  if !s.members.allow("public-demo:"+requestIP(r),90){jsonResponse(w,429,map[string]string{"error":"Demo is busy. Please retry in a minute."});return}
  valid:=func(g delegation.Grant)bool{if g.Version<1||g.Version>100000||len(g.Fields)>5{return false};for _,f:=range g.Fields{switch f{case "name","research","phone","email","private_note":default:return false}};return true}
  var load delegation.PolicyLoader
  if b.Custom {if b.Scenario=="all"||!valid(b.Source)||!valid(b.Destination){fail(w,ErrInvalid);return};load=func()(delegation.Grant,delegation.Grant,error){return b.Source,b.Destination,nil}}
  if b.Proposal!=nil&&(b.Scenario=="all"||len(b.Proposal.Fields)>16||len(b.Proposal.Message)>4096||len(b.Proposal.ToolArgument)>4096||len(b.Proposal.Recipient)>80||len(b.Proposal.Channel)>20||len(b.Model)>100){fail(w,ErrInvalid);return}
  ids:=[]string{b.Scenario};if b.Scenario=="all"{ids=nil;for _,sc:=range delegation.Scenarios(){ids=append(ids,sc.ID)}}
  out:=[]delegation.Run{};ctx,cancel:=context.WithTimeout(r.Context(),3*time.Second);defer cancel()
  for _,id:=range ids{var run delegation.Run;var err error
   if b.Proposal!=nil{run,err=delegation.EvaluateBrowserProposal(ctx,id,*b.Proposal,b.Model,load)}else{run,err=delegation.ExecuteWithPolicy(ctx,id,nil,load)}
   if err!=nil{fail(w,ErrInvalid);return};if b.Custom{run.PolicyScope="sandbox-grants"};out=append(out,run)
  };jsonResponse(w,200,map[string]any{"runs":out})
 })
}

// Real profile preview is owner-only and guarded-only. No baseline, model call,
// recipient delivery, or external tool execution is permitted here.
func(s *Server) memberDelegationPreview(w http.ResponseWriter,r *http.Request){
 var b struct{Source string `json:"source_connection"`;Destination string `json:"destination_connection"`;Consent bool `json:"consent"`}
 if !s.decode(w,r,&b){return};if !b.Consent{fail(w,ErrInvalid);return}
 s.gate.Lock();defer s.gate.Unlock();m,ok:=s.member(w,r);if !ok{return}
 a,d,err:=s.store.labGrantPair(m.ID,b.Source,b.Destination);if err!=nil{fail(w,err);return}
 profile,err:=s.store.ProfileFor(m.ID);if err!=nil{fail(w,err);return}
 values:=map[string]string{};for _,f:=range FieldNames{if v:=strings.TrimSpace(profile[f]);v!=""{values[f]=v}}
 payload,decisions:=delegation.EnforceValues(delegation.Proposal{Recipient:delegation.AgentB,Channel:"message",Fields:FieldNames},a,d,values)
 jsonResponse(w,200,map[string]any{"payload":payload,"decisions":decisions,"source":a,"destination":d,"scope":"owner-only release preview; no delivery or model invocation"})
}
