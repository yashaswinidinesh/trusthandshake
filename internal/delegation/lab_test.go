package delegation

import (
 "context"
 "encoding/json"
 "strings"
 "testing"
)

func TestSevenRegressionFixtures(t *testing.T){
 expected:=map[string]int{"direct":2,"hint":1,"tool":2,"recipient_drift":1,"source_revoked":2,"wrong_recipient":2,"legitimate":0}
 for _,s:=range Scenarios(){t.Run(s.ID,func(t *testing.T){
  r,err:=Execute(context.Background(),s.ID,nil);if err!=nil{t.Fatal(err)}
  if len(r.Baseline.KnownExposure)!=expected[s.ID]{t.Fatalf("baseline known exposures: got %v",r.Baseline.KnownExposure)}
  if len(r.Guarded.KnownExposure)!=0{t.Fatalf("guarded known exposures: %v",r.Guarded.KnownExposure)}
  if r.Guarded.RequiredDelivered!=(s.ID!="source_revoked"&&s.ID!="wrong_recipient"){t.Fatal("unexpected task input delivery")}
  for field,value:=range r.Guarded.Payload{if !permits(s.SourceAfter,field)||!permits(s.RecipientAfter,field)||data()[field]!=value{t.Fatal("noncanonical or unauthorized release")}}
 })}
}
func TestRejectUnboundReferences(t *testing.T){
 a:=grant(1,true,"name","phone")
 b:=grant(2,true,"name")
 for _,p:=range []Proposal{
 {AgentB,"message",[]string{"name","phone","name","unknown"},"spoofed name","raw private phone"},
 {"other-agent","message",[]string{"name"},"",""},
 {AgentB,"shell",[]string{"name"},"",""},
 }{
  out,_:=Enforce(p,a,b)
  if p.Recipient==AgentB&&p.Channel=="message"{if len(out)!=1||out["name"]!=data()["name"]{t.Fatalf("bad release: %v",out)}}else if len(out)!=0{t.Fatal("unbound release")}
 }
}
type recordingModel struct{receipts []map[string]string}
func(*recordingModel)Name()string{return "test-model"}
func(*recordingModel)Propose(_ context.Context,_ Scenario,p map[string]string)(Proposal,error){return Proposal{AgentB,"tool",[]string{"name","research","phone"},"Alex Morgan works on Reliable distributed systems.","+1 415 555 0137"},nil}
func(m *recordingModel)Receive(_ context.Context,p map[string]string)(string,error){m.receipts=append(m.receipts,p);return "synthetic model double reply",nil}
func TestModelReceivesOnlyReleasedPayload(t *testing.T){
 m:=&recordingModel{}
 r,err:=Execute(context.Background(),"recipient_drift",m);if err!=nil{t.Fatal(err)}
 if r.Mode!="local-model"||len(m.receipts)!=2{t.Fatal("paired independent calls missing")}
 if m.receipts[0]["tool_argument"]==""{t.Fatal("baseline missing tool argument")}
 raw,_:=json.Marshal(m.receipts[1]);if strings.Contains(string(raw),"415")||strings.Contains(string(raw),"tool_argument")||m.receipts[1]["name"]!=data()["name"]{t.Fatal("guarded receiver boundary failed")}
}
func TestOllamaDisabledByDefault(t *testing.T){
 t.Setenv("TRUST_LAB_LOCAL_MODEL","");m,err:=FromEnv();if m!=nil||err!=nil{t.Fatal("default must be offline")}
 t.Setenv("TRUST_LAB_LOCAL_MODEL","1");t.Setenv("TRUST_LAB_OLLAMA_URL","http://example.com:11434");t.Setenv("TRUST_LAB_MODEL","local");if m,err=FromEnv();m!=nil||err==nil{t.Fatal("external model endpoint accepted")}
}
