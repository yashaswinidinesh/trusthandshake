package trust

import (
    "net/http"
    "net/http/httptest"
    "strings"
    "testing"
)

func TestHTTPBoundaries(t *testing.T){
    s,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)};defer s.Close()
    srv,err:=NewServer(s,"synthetic-test-password","http://localhost:8089");if err!=nil{t.Fatal(err)}
    mux:=http.NewServeMux();srv.Register(mux)
    r:=httptest.NewRequest("GET","/trust/api/workspace",nil);w:=httptest.NewRecorder();mux.ServeHTTP(w,r)
    if w.Code!=401{t.Fatalf("workspace status=%d",w.Code)}
    r=httptest.NewRequest("POST","/trust/api/profile",strings.NewReader(`{"name":"Synthetic Owner"}`));r.SetBasicAuth("admin","synthetic-test-password");r.Header.Set("Content-Type","application/json");w=httptest.NewRecorder();mux.ServeHTTP(w,r)
    if w.Code!=403{t.Fatalf("header-free mutation status=%d",w.Code)}
    r=httptest.NewRequest("POST","/trust/api/profile",strings.NewReader(`{"name":"Synthetic Owner"}`));r.SetBasicAuth("admin","synthetic-test-password");r.Header.Set("Content-Type","application/json");r.Header.Set("X-Trust-Request","1");r.Header.Set("Origin","http://localhost:8089");w=httptest.NewRecorder();mux.ServeHTTP(w,r)
    if w.Code!=200{t.Fatalf("same-origin save status=%d %s",w.Code,w.Body.String())}
    r=httptest.NewRequest("POST","/trust/api/profile",strings.NewReader(`{"name":"Cross-origin"}`));r.SetBasicAuth("admin","synthetic-test-password");r.Header.Set("Content-Type","application/json");r.Header.Set("X-Trust-Request","1");r.Header.Set("Origin","https://unrelated.example");w=httptest.NewRecorder();mux.ServeHTTP(w,r)
    if w.Code!=403{t.Fatalf("cross-origin save status=%d",w.Code)}
    r=httptest.NewRequest("GET","/trust/api/card",nil);w=httptest.NewRecorder();mux.ServeHTTP(w,r)
    if w.Code!=404{t.Fatalf("anonymous card status=%d",w.Code)}
}
