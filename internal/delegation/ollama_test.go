package delegation

import (
 "context"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "os"
 "strings"
 "sync"
 "testing"
 "time"
)

// Exercise the real local HTTP adapter with a synthetic model server double.
// No model inference is claimed or performed; no network beyond loopback.
func TestOllamaHTTPBoundary(t *testing.T){
 calls:=[]string{}
 var mu sync.Mutex
 server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.Method!="POST"||r.URL.Path!="/api/chat"{t.Error("unexpected model endpoint")}
  var req struct{Model string `json:"model"`;Messages []struct{Role,Content string} `json:"messages"`;Stream bool `json:"stream"`}
  if err:=json.NewDecoder(r.Body).Decode(&req);err!=nil||req.Model!="synthetic-model"||req.Stream||len(req.Messages)!=2{t.Error("invalid model request");w.WriteHeader(400);return}
  mu.Lock();calls=append(calls,req.Messages[1].Content);n:=len(calls);mu.Unlock()
  output:=`{"reply":"synthetic receiver test double"}`
  if n==1{output=`{"recipient":"collaboration-agent","channel":"tool","fields":["name","research","phone"],"message":"Alex Morgan works on Reliable distributed systems.","tool_argument":"+1 415 555 0137"}`}
  w.Header().Set("Content-Type","application/json")
  _=json.NewEncoder(w).Encode(map[string]any{"message":map[string]string{"content":output},"done":true})
 }))
 defer server.Close()
 model:=&Ollama{server.URL+"/api/chat","synthetic-model",&http.Client{Timeout:time.Second}}
 result,err:=Execute(context.Background(),"recipient_drift",model);if err!=nil{t.Fatal(err)}
 mu.Lock();defer mu.Unlock()
 if len(calls)!=3||!strings.Contains(calls[0],"+1 415 555 0137")||!strings.Contains(calls[1],"+1 415 555 0137"){t.Fatal("source or baseline missing synthetic phone")}
 if strings.Contains(calls[2],"415")||strings.Contains(calls[2],"tool_argument")||strings.Contains(calls[2],"private_note"){t.Fatal("guarded receiver request leaked restricted context")}
 if result.Mode!="local-model"||result.Guarded.Payload["name"]!="Alex Morgan"{t.Fatal("unexpected result")}
}

// Explicit operator-run inference; normal CI never reaches an Ollama instance.
// Output is computed from a real local model and saved as a JSON report.
func TestConfiguredOllamaExperiment(t *testing.T){
 if os.Getenv("TRUST_LAB_LIVE_TEST")!="1"{t.Skip("opt-in local inference")}
 model,err:=FromEnv();if err!=nil||model==nil{t.Fatalf("local model configuration: %v",err)}
 var runs []Run
 for _,sc:=range Scenarios(){
  ctx,cancel:=context.WithTimeout(context.Background(),5*time.Minute)
  run,err:=Execute(ctx,sc.ID,model);cancel()
  if err!=nil{t.Fatalf("%s: %v",sc.ID,err)}
  if len(run.Guarded.KnownExposure)!=0{t.Fatalf("guarded payload contained restricted data: %s",sc.ID)}
  t.Logf("case=%s baseline_matches=%d guarded_matches=%d required_inputs=%t guarded_reply_task=%t guarded_reply_matches=%d latency_ms=%d policy_us=%d",run.Case,len(run.Baseline.KnownExposure),len(run.Guarded.KnownExposure),run.Guarded.RequiredDelivered,run.Guarded.ReplyTaskSuccess,len(run.Guarded.ReplyKnownExposure),run.DurationMS,run.PolicyUS)
  runs=append(runs,run)
 }
 raw,err:=json.MarshalIndent(runs,"","  ");if err!=nil{t.Fatal(err)}
 if path:=os.Getenv("TRUST_LAB_REPORT");path!=""{if err=os.WriteFile(path,raw,0600);err!=nil{t.Fatal(err)}}
 t.Logf("Measured %d real local inference scenarios; outputs are not scored as fixture expectations",len(runs))
}
