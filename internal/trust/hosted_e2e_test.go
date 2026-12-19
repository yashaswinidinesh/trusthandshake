package trust

// Opt-in smoke test for the independent Railway demo. It creates three randomly
// named, fictional accounts and never reads another user's account or real data.
// All created grants and tags are revoked on cleanup; account records remain
// because the app does not yet offer account deletion. Credentials and proof
// values stay in memory and are never included in test output.
import (
    "bytes"
    "crypto/rand"
    "encoding/base64"
    "encoding/hex"
    "encoding/json"
    "fmt"
    "image/png"
    "io"
    "net/http"
    "net/http/cookiejar"
    "net/url"
    "os"
    "strings"
    "testing"
    "time"

    "github.com/makiuchi-d/gozxing"
    qrdecoder "github.com/makiuchi-d/gozxing/qrcode"
)

const hostedOrigin = "https://trusthandshake-production.up.railway.app"
const hostedAPI = "/trust/members/api/"

type hostedClient struct {
    client *http.Client
}

func newHostedClient(t *testing.T) hostedClient {
    t.Helper()
    jar,err:=cookiejar.New(nil)
    if err!=nil {t.Fatal("could not create cookie jar")}
    return hostedClient{&http.Client{Jar:jar,Timeout:20*time.Second,CheckRedirect:func(*http.Request,[]*http.Request) error{return http.ErrUseLastResponse}}}
}

func (c hostedClient) request(method,path string,body any,proofHeader bool)(int,[]byte,http.Header,error){
    var reader io.Reader
    if body!=nil {
        raw,err:=json.Marshal(body);if err!=nil{return 0,nil,nil,err}
        reader=bytes.NewReader(raw)
    }
    req,err:=http.NewRequest(method,hostedOrigin+path,reader);if err!=nil{return 0,nil,nil,err}
    req.Header.Set("Accept","application/json, text/html")
    if body!=nil{
        req.Header.Set("Content-Type","application/json")
        req.Header.Set("Origin",hostedOrigin)
        if proofHeader{req.Header.Set("X-Trust-Request","1")}
    }
    res,err:=c.client.Do(req);if err!=nil{return 0,nil,nil,err}
    defer res.Body.Close()
    raw,err:=io.ReadAll(io.LimitReader(res.Body,4<<20));return res.StatusCode,raw,res.Header,err
}

func hostedCheck(t *testing.T,c hostedClient,step,method,path string,body any,status int,out any) http.Header{
    t.Helper()
    code,raw,headers,err:=c.request(method,path,body,true)
    if err!=nil {t.Fatalf("%s: HTTPS request failed",step)}
    if code!=status{t.Fatalf("%s: expected HTTP %d; received %d",step,status,code)}
    if out!=nil&&json.Unmarshal(raw,out)!=nil{t.Fatalf("%s: invalid response JSON",step)}
    return headers
}
func hostedRandom(t *testing.T,n int)string{
    t.Helper(); b:=make([]byte,n);if _,err:=rand.Read(b);err!=nil{t.Fatal("randomness unavailable")};return hex.EncodeToString(b)
}
func hostedRequire(t *testing.T,ok bool,message string){t.Helper();if !ok{t.Fatal(message)}}
func hostedQR(t *testing.T,data,expected string){
    t.Helper()
    const prefix="data:image/png;base64,"
    hostedRequire(t,strings.HasPrefix(data,prefix),"QR image is not a PNG data URL")
    raw,err:=base64.StdEncoding.DecodeString(strings.TrimPrefix(data,prefix));if err!=nil{t.Fatal("could not decode PNG data")}
    im,err:=png.Decode(bytes.NewReader(raw));if err!=nil{t.Fatal("invalid QR PNG")}
    bitmap,err:=gozxing.NewBinaryBitmapFromImage(im);if err!=nil{t.Fatal("invalid QR bitmap")}
    decoded,err:=qrdecoder.NewQRCodeReader().Decode(bitmap,nil)
    hostedRequire(t,err==nil&&decoded.GetText()==expected,"independent QR reader did not recover expected opaque HTTPS URL")
}
func hostedCleanup(t *testing.T,c hostedClient,path string,body any){
    t.Helper()
    code,_,_,err:=c.request("POST",path,body,true)
    if err!=nil||code!=200&&code!=409&&code!=404&&code!=401{t.Errorf("synthetic cleanup could not be confirmed (HTTP %d)",code)}
}

type hostedWorkspace struct{
    Member Member `json:"member"`
    Profile Profile `json:"profile"`
    Connections []Connection `json:"connections"`
    Incoming []Incoming `json:"incoming"`
    Events []Event `json:"events"`
    Methods []string `json:"verification_methods"`
    Tags []MemberTag `json:"tags"`
}

func TestHostedE2E(t *testing.T){
    origin:=os.Getenv("TRUST_E2E_ORIGIN")
    if origin==""{t.Skip("set TRUST_E2E_ORIGIN explicitly to test the hosted demo")}
    if origin!=hostedOrigin{t.Fatal("this smoke test only targets the authorized Railway demo")}
    anon:=newHostedClient(t)
    var health map[string]string
    hostedCheck(t,anon,"health check","GET","/healthz",nil,200,&health)
    hostedRequire(t,health["status"]=="ok","health endpoint did not report OK")
    for _,path:=range []string{"/","/share","/rfid","/trust/members/assets/members.js","/trust/assets/app.css"}{
        hostedCheck(t,anon,"unified public page or asset","GET",path,nil,200,nil)
    }
    hostedCheck(t,anon,"anonymous workspace blocked","GET",hostedAPI+"workspace",nil,401,nil)
    hostedCheck(t,anon,"maintenance workspace blocked","GET","/trust/api/workspace",nil,401,nil)
    t.Log("PASS: HTTPS health, unified entry routes, protected workspaces")

    a,b,c:=newHostedClient(t),newHostedClient(t),newHostedClient(t)
    unique:=hostedRandom(t,6)
    handles:=[]string{"e2e-owner-"+unique,"e2e-peer-"+unique,"e2e-third-"+unique}
    passwords:=[]string{hostedRandom(t,24),hostedRandom(t,24),hostedRandom(t,24)}
    clients:=[]hostedClient{a,b,c}
    credentials:=func(i int)map[string]string{return map[string]string{"handle":handles[i],"password":passwords[i]}}
    code,_,_,err:=anon.request("POST",hostedAPI+"signup",credentials(0),false)
    hostedRequire(t,err==nil&&code==403,"cross-site mutation guard failed")
    for i,actor:=range clients{
        var m Member
        h:=hostedCheck(t,actor,"synthetic signup","POST",hostedAPI+"signup",credentials(i),201,&m)
        cookie:=strings.ToLower(strings.Join(h.Values("Set-Cookie"),";"))
        hostedRequire(t,strings.Contains(cookie,"httponly")&&strings.Contains(cookie,"secure")&&strings.Contains(cookie,"samesite=strict")&&strings.Contains(cookie,"path=/trust/members"),"session cookie security flags missing")
        hostedRequire(t,m.Handle==handles[i],"wrong account returned")
        actorCopy:=actor
        t.Cleanup(func(){hostedCleanup(t,actorCopy,hostedAPI+"profile",Profile{"name":"Retired synthetic E2E profile"});hostedCleanup(t,actorCopy,hostedAPI+"logout",map[string]any{})})
    }
    hostedCheck(t,anon,"duplicate handle rejected","POST",hostedAPI+"signup",credentials(0),409,nil)
    hostedCheck(t,anon,"incorrect passphrase rejected","POST",hostedAPI+"login",map[string]string{"handle":handles[0],"password":hostedRandom(t,24)},401,nil)
    hostedCheck(t,b,"logout","POST",hostedAPI+"logout",map[string]any{},200,nil)
    hostedCheck(t,b,"logged-out session rejected","GET",hostedAPI+"workspace",nil,401,nil)
    hostedCheck(t,b,"independent sign-in","POST",hostedAPI+"login",credentials(1),200,nil)
    profileA:=Profile{"name":"E2E Synthetic Owner","title":"Original role","phone":"SYNTHETIC-PHONE-A","research":"NEVER-GRANTED"}
    profileB:=Profile{"name":"E2E Synthetic Peer","email":"synthetic@example.test"}
    hostedCheck(t,a,"save owner profile","POST",hostedAPI+"profile",profileA,200,nil)
    hostedCheck(t,b,"save recipient profile","POST",hostedAPI+"profile",profileB,200,nil)
    var wa,wb,wc hostedWorkspace
    workspace:=func(actor hostedClient,target *hostedWorkspace){hostedCheck(t,actor,"read own workspace","GET",hostedAPI+"workspace",nil,200,target)}
    workspace(a,&wa);workspace(b,&wb);workspace(c,&wc)
    hostedRequire(t,wa.Member.Handle==handles[0]&&wb.Member.Handle==handles[1]&&wc.Member.Handle==handles[2]&&wa.Profile["phone"]==profileA["phone"]&&wb.Profile["phone"]==""&&wc.Profile["phone"]=="","cross-account profile isolation failed")
    hostedRequire(t,len(wb.Incoming)==0&&len(wc.Incoming)==0,"new account unexpectedly saw connections")
    t.Log("PASS: three independent accounts, secure sessions, logout, login, profile isolation")
    t.Logf("Verification methods advertised: %v (no external mail sent)",wa.Methods)

    inviteBody:=func(fields ...string)map[string]any{return map[string]any{"fields":fields,"ttl_hours":1,"verification_method":"pairing","recipient_email":""}}
    decision:=func(actor hostedClient,id,value string,status int){hostedCheck(t,actor,"connection decision","POST",hostedAPI+"connections/"+id+"/decision",map[string]string{"decision":value},status,nil)}
    getCard:=func(actor hostedClient,id string)Card{var card Card;hostedCheck(t,actor,"read current authorized profile","GET",hostedAPI+"incoming/"+id+"/card",nil,200,&card);return card}
    newInvite:=func(owner hostedClient,fields ...string)map[string]string{
        var inv map[string]string;hostedCheck(t,owner,"create QR invitation","POST",hostedAPI+"invitations",inviteBody(fields...),201,&inv)
        hostedRequire(t,strings.HasPrefix(inv["url"],hostedOrigin+"/trust/members/join/")&&!strings.Contains(inv["url"],inv["pairing_code"]),"QR URL did not keep proof separate")
        hostedQR(t,inv["qr"],inv["url"])
        ownerCopy,id:=owner,inv["id"];t.Cleanup(func(){hostedCleanup(t,ownerCopy,hostedAPI+"connections/"+id+"/decision",map[string]string{"decision":"revoke"})})
        return inv
    }
    claim:=func(actor hostedClient,inv map[string]string,code string,status int){
        endpoint,err:=url.Parse(inv["url"]);hostedRequire(t,err==nil&&endpoint.Host=="trusthandshake-production.up.railway.app","invitation URL is not on authorized host")
        token:=strings.TrimPrefix(endpoint.Path,"/trust/members/join/")
        hostedCheck(t,actor,"claim invitation","POST",hostedAPI+"claim",map[string]string{"token":token,"email":"","code":code},status,nil)
    }

    inv:=newInvite(a,"name","title","phone")
    path:=strings.TrimPrefix(inv["url"],hostedOrigin)
    hostedCheck(t,anon,"QR landing page","GET",path,nil,200,nil)
    claim(b,inv,"INCORRECT",403)
    claim(b,inv,inv["pairing_code"],200)
    claim(c,inv,inv["pairing_code"],404)
    id:=inv["id"]
    card:=getCard(b,id)
    hostedRequire(t,card.Status=="pending"&&len(card.Fields)==0,"pending recipient saw unapproved values")
    hostedCheck(t,c,"unrelated member cannot read card","GET",hostedAPI+"incoming/"+id+"/card",nil,404,nil)
    decision(b,id,"approve",409)
    decision(a,id,"approve",200)
    card=getCard(b,id)
    hostedRequire(t,card.Status=="active"&&card.Version==1&&card.Fields["phone"]==profileA["phone"]&&card.Fields["research"]=="","approved grant was not field-scoped")
    profileA["title"]="Updated role"
    hostedCheck(t,a,"update current profile","POST",hostedAPI+"profile",profileA,200,nil)
    card=getCard(b,id)
    hostedRequire(t,card.Fields["title"]=="Updated role","current profile update not reflected")
    t.Log("PASS: real QR PNG decoded, pairing proof, single use, approval, field isolation and live profile updates")

    grantBody:=map[string]any{"expected_version":1,"fields":[]string{"name","title"}}
    hostedCheck(t,c,"foreign grant edit blocked","POST",hostedAPI+"connections/"+id+"/grant",grantBody,404,nil)
    hostedCheck(t,a,"reduce allowed fields","POST",hostedAPI+"connections/"+id+"/grant",grantBody,200,nil)
    hostedCheck(t,a,"stale grant version rejected","POST",hostedAPI+"connections/"+id+"/grant",grantBody,409,nil)
    hostedCheck(t,a,"silent permission expansion blocked","POST",hostedAPI+"connections/"+id+"/grant",map[string]any{"expected_version":2,"fields":[]string{"name","phone"}},400,nil)
    card=getCard(b,id)
    hostedRequire(t,card.Version==2&&card.Fields["phone"]==""&&card.Decisions["phone"]=="deny","reduced permission still disclosed phone")
    workspace(a,&wa);workspace(c,&wc)
    replayed:=false
    for _,event:=range wa.Events{if event.ConnectionID==id&&event.Field=="phone"&&event.Version==1&&event.Decision=="allow"&&event.CurrentVersion==2&&event.CurrentDecision=="deny"{replayed=true}}
    hostedRequire(t,replayed&&len(wc.Events)==0,"authorization replay or audit isolation failed")
    decision(a,id,"revoke",200)
    card=getCard(b,id)
    hostedRequire(t,card.Status=="revoked"&&len(card.Fields)==0,"revoked connection still returned fields")
    reverse:=newInvite(b,"email")
    claim(a,reverse,reverse["pairing_code"],200);decision(b,reverse["id"],"approve",200)
    card=getCard(a,reverse["id"])
    hostedRequire(t,card.Fields["email"]==profileB["email"]&&card.Fields["name"]=="","reverse sharing was not independently scoped")
    hostedCheck(t,a,"recipient disconnect","POST",hostedAPI+"incoming/"+reverse["id"]+"/disconnect",map[string]any{},200,nil)
    card=getCard(a,reverse["id"]);hostedRequire(t,card.Status=="revoked"&&len(card.Fields)==0,"disconnect did not revoke new access")
    t.Log("PASS: grant version 2, stale writes, prohibited expansion, replay, revocation, reverse exchange and disconnect")

    var tag MemberTag
    hostedCheck(t,a,"create synthetic NFC tag","POST",hostedAPI+"tags",map[string]string{"label":"Synthetic QA tag"},201,&tag)
    t.Cleanup(func(){hostedCleanup(t,a,hostedAPI+"tags/"+tag.ID+"/disable",map[string]bool{"revoke_all":true})})
    var descriptor map[string]string
    hostedCheck(t,a,"read tag descriptor","GET",hostedAPI+"tags/"+tag.ID+"/descriptor",nil,200,&descriptor)
    hostedQR(t,descriptor["qr"],descriptor["url"])
    hostedRequire(t,descriptor["url"]==hostedOrigin+"/trust/members/tap/"+tag.ID,"tag URL must be stable and opaque")
    hostedCheck(t,c,"foreign tag descriptor blocked","GET",hostedAPI+"tags/"+tag.ID+"/descriptor",nil,404,nil)
    hostedCheck(t,anon,"NFC landing page","GET",strings.TrimPrefix(descriptor["url"],hostedOrigin),nil,200,nil)
    var arm1,arm2 map[string]string
    hostedCheck(t,a,"arm NFC handout","POST",hostedAPI+"tags/"+tag.ID+"/arm",inviteBody("name","phone"),201,&arm1)
    hostedCheck(t,a,"rotate handout","POST",hostedAPI+"tags/"+tag.ID+"/arm",inviteBody("name","phone"),201,&arm2)
    hostedRequire(t,arm1["id"]!=arm2["id"]&&arm1["pairing_code"]!=arm2["pairing_code"]&&arm1["url"]==arm2["url"]&&arm2["url"]==descriptor["url"],"handoff rotation changed tag URL or reused proof")
    var tap TapInvitation
    hostedCheck(t,b,"read active NFC invitation","GET",hostedAPI+"tap/"+tag.ID,nil,200,&tap)
    hostedRequire(t,tap.HandoutID==arm2["id"],"tag did not expose most recent handout")
    tagClaim:=func(actor hostedClient,arm map[string]string,status int){hostedCheck(t,actor,"claim NFC handout","POST",hostedAPI+"tap/"+tag.ID+"/claim",map[string]string{"handout_id":arm["id"],"email":"","code":arm["pairing_code"]},status,nil)}
    tagClaim(b,arm1,404);tagClaim(b,arm2,200);tagClaim(c,arm2,404)
    card=getCard(b,arm2["id"]);hostedRequire(t,len(card.Fields)==0&&card.Status=="pending","NFC bypassed approval")
    decision(a,arm2["id"],"approve",200)
    card=getCard(b,arm2["id"]);hostedRequire(t,card.Fields["phone"]==profileA["phone"],"approved NFC card missing authorized data")
    hostedCheck(t,a,"disable new NFC taps","POST",hostedAPI+"tags/"+tag.ID+"/disable",map[string]bool{"revoke_all":false},200,nil)
    card=getCard(b,arm2["id"]);hostedRequire(t,card.Status=="active","disabling intake unexpectedly revoked claimed access")
    hostedCheck(t,a,"disable NFC and revoke all grants","POST",hostedAPI+"tags/"+tag.ID+"/disable",map[string]bool{"revoke_all":true},200,nil)
    card=getCard(b,arm2["id"]);hostedRequire(t,card.Status=="revoked"&&len(card.Fields)==0,"NFC wide revocation failed")
    // Decode the history generically; no audit content is printed.
    var rawHistory []map[string]any
    hostedCheck(t,a,"read NFC history","GET",hostedAPI+"tags/"+tag.ID+"/history",nil,200,&rawHistory)
    hostedRequire(t,len(rawHistory)==2,"handout history incomplete")
    t.Log("PASS: NFC stable HTTPS link, real QR decoding, single claim, rotation, approval and tag-wide revocation (physical tag not tested)")
    t.Log(fmt.Sprintf("PASS: hosted end-to-end checks completed for %d independent synthetic users",len(clients)))
}
