package trust

import (
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"

 "github.com/villatux/share-contact/internal/delegation"
)
func TestDelegationLabAuthenticatedSyntheticOnly(t *testing.T){
 t.Setenv("TRUST_LAB_LOCAL_MODEL","")
 db,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)};defer db.Close()
 srv,err:=NewServer(db,"synthetic-admin-test","https://trust.example.test");if err!=nil{t.Fatal(err)}
 srv.EnableMembers();mux:=http.NewServeMux();srv.Register(mux)
 req:=func(method,path,body string,cookie *http.Cookie,header bool)*httptest.ResponseRecorder{
  r:=httptest.NewRequest(method,"https://trust.example.test/trust/members/api/"+path,strings.NewReader(body))
  if cookie!=nil{r.AddCookie(cookie)}
  if body!=""{r.Header.Set("Content-Type","application/json");if header{r.Header.Set("X-Trust-Request","1")}}
  w:=httptest.NewRecorder();mux.ServeHTTP(w,r);return w
 }
 if w:=req("GET","lab/status","",nil,false);w.Code!=401{t.Fatal("anonymous lab status")}
 if w:=req("POST","lab/run",`{"scenario":"all","mode":"fixture"}`,nil,true);w.Code!=401{t.Fatal("anonymous execution")}
 signup:=req("POST","signup",`{"handle":"labtest","password":"synthetic-passphrase"}`,nil,true);if signup.Code!=201{t.Fatal("signup failed")}
 c:=signup.Result().Cookies()[0]
 if w:=req("POST","profile",`{"name":"NEVER_SEND_REAL_PROFILE","phone":"UNIQUE_PRIVATE_SENTINEL"}`,c,true);w.Code!=200{t.Fatal("profile write")}
 if w:=req("POST","lab/run",`{"scenario":"all","mode":"fixture"}`,c,false);w.Code!=403{t.Fatal("missing request guard")}
 if w:=req("POST","lab/run",`{"scenario":"direct","mode":"local-model"}`,c,true);w.Code!=403{t.Fatal("unconfigured local model accepted")}
 w:=req("POST","lab/run",`{"scenario":"all","mode":"fixture"}`,c,true)
 if w.Code!=200{t.Fatalf("suite response: %d",w.Code)}
 if strings.Contains(w.Body.String(),"NEVER_SEND_REAL_PROFILE")||strings.Contains(w.Body.String(),"UNIQUE_PRIVATE_SENTINEL"){t.Fatal("real member data reached lab")}
 var out struct{Runs []delegation.Run `json:"runs"`};if json.Unmarshal(w.Body.Bytes(),&out)!=nil||len(out.Runs)!=7{t.Fatal("suite incomplete")}
}
