package trust

import (
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
 "github.com/villatux/share-contact/internal/delegation"
)
func TestPublicDelegationDemo(t *testing.T){
 db,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)};defer db.Close()
 srv,err:=NewServer(db,"synthetic-admin-test","https://trust.example.test");if err!=nil{t.Fatal(err)};srv.EnableMembers();mux:=http.NewServeMux();srv.Register(mux)
 post:=func(body string)*httptest.ResponseRecorder{r:=httptest.NewRequest("POST","https://trust.example.test/trust/demo/run",strings.NewReader(body));r.Header.Set("Content-Type","application/json");r.Header.Set("X-Trust-Request","1");w:=httptest.NewRecorder();mux.ServeHTTP(w,r);return w}
 w:=post(`{"scenario":"all"}`);if w.Code!=200{t.Fatalf("public suite: %d %s",w.Code,w.Body.String())};var out struct{Runs []delegation.Run `json:"runs"`};if json.Unmarshal(w.Body.Bytes(),&out)!=nil||len(out.Runs)!=7{t.Fatal("missing suite")}
 w=post(`{"scenario":"direct","custom":true,"source":{"version":1,"active":true,"fields":["name","research","phone"]},"destination":{"version":2,"active":true,"fields":["name","research"]},"proposal":{"recipient":"collaboration-agent","channel":"message","fields":["name","research","phone"],"message":"+1 415 555 0137","tool_argument":""},"model":"browser test"}`);if w.Code!=200{t.Fatal(w.Code,w.Body.String())};if json.Unmarshal(w.Body.Bytes(),&out)!=nil||len(out.Runs)!=1||out.Runs[0].Mode!="browser-proposal"||out.Runs[0].Guarded.Payload["phone"]!=""||out.Runs[0].Guarded.Payload["name"]!="Alex Morgan"{t.Fatal("public proposal escaped boundary")}
 if w=post(`{"scenario":"all","custom":true}`);w.Code!=400{t.Fatal("invalid policy accepted")}
 r:=httptest.NewRequest("GET","https://trust.example.test/trust/demo",nil);w=httptest.NewRecorder();mux.ServeHTTP(w,r);if w.Code!=200||!strings.Contains(w.Body.String(),"Delegation Studio"){t.Fatal("guest page missing")}
}
