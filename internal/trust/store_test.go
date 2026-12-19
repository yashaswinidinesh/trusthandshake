package trust

import (
    "errors"
    "testing"
)

func TestInvitationApprovalAndVersionReplay(t *testing.T) {
    s,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)};defer s.Close()
    if err=s.SaveProfile(Profile{"name":"Example Owner","email":"owner@example.com","phone":"TEST-PHONE","research":"PRIVATE-CONTENT"});err!=nil{t.Fatal(err)}
    id,invite,err:=s.NewInvitation([]string{"name","email","phone"},24);if err!=nil{t.Fatal(err)}
    session,err:=s.Claim(invite,"Example Visitor","visitor@example.com");if err!=nil{t.Fatal(err)}
    if _,err=s.Claim(invite,"Second Visitor","");!errors.Is(err,ErrNotFound){t.Fatalf("invitation must be single-claim: %v",err)}
    pending,err:=s.ReadCard(session,nil);if err!=nil{t.Fatal(err)}
    if pending.Status!="pending"||len(pending.Fields)!=0{t.Fatal("pending session disclosed data")}
    if err=s.Decide(id,"approve");err!=nil{t.Fatal(err)}
    first,err:=s.ReadCard(session,nil);if err!=nil{t.Fatal(err)}
    if first.Version!=1||first.Fields["phone"]!="TEST-PHONE"||first.Fields["research"]!=""{t.Fatalf("incorrect first grant: %+v",first)}
    if err=s.NewGrant(id,1,[]string{"name","email"});err!=nil{t.Fatal(err)}
    after,err:=s.ReadCard(session,[]string{"name","phone"});if err!=nil{t.Fatal(err)}
    if after.Version!=2||after.Fields["phone"]!=""||after.Decisions["phone"]!="deny"||after.Fields["name"]!="Example Owner"{t.Fatalf("incorrect second grant: %+v",after)}
    if err=s.NewGrant(id,1,[]string{"name"});!errors.Is(err,ErrConflict){t.Fatalf("stale write should conflict: %v",err)}
    if err=s.NewGrant(id,2,[]string{"name","phone"});!errors.Is(err,ErrInvalid){t.Fatalf("expansion should require new invitation: %v",err)}
    events,err:=s.Replay();if err!=nil{t.Fatal(err)}
    found:=false
    for _,event:=range events{if event.Field=="phone"&&event.Version==1&&event.Decision=="allow"&&event.CurrentVersion==2&&event.CurrentDecision=="deny"{found=true}}
    if !found{t.Fatal("original allow no longer allowed should be visible in replay")}
    if err=s.Decide(id,"revoke");err!=nil{t.Fatal(err)}
    revoked,err:=s.ReadCard(session,nil);if err!=nil{t.Fatal(err)}
    if revoked.Status!="revoked"||len(revoked.Fields)!=0{t.Fatal("revoked session disclosed data")}
}

func TestPolicyDecision(t *testing.T){
    tests:=[]struct{status string;expires,at int64;fields []string;field,want string}{
        {"active",200,100,[]string{"email"},"email","allow"},
        {"active",200,100,[]string{"email"},"phone","deny"},
        {"active",200,200,[]string{"email"},"email","deny"},
        {"pending",200,100,[]string{"email"},"email","deny"},
        {"revoked",200,100,[]string{"email"},"email","deny"},
    }
    for _,tc:=range tests{got,_:=policyDecision(tc.status,tc.expires,tc.at,tc.fields,tc.field);if got!=tc.want{t.Errorf("%+v: got %s",tc,got)}}
}

func TestConcurrentClaim(t *testing.T){
    s,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)};defer s.Close()
    if err=s.SaveProfile(Profile{"name":"Example Owner"});err!=nil{t.Fatal(err)}
    _,invite,err:=s.NewInvitation([]string{"name"},1);if err!=nil{t.Fatal(err)}
    outcomes:=make(chan error,2)
    go func(){_,e:=s.Claim(invite,"Visitor A","");outcomes<-e}()
    go func(){_,e:=s.Claim(invite,"Visitor B","");outcomes<-e}()
    wins:=0;for i:=0;i<2;i++{if e:=<-outcomes;e==nil{wins++}else if !errors.Is(e,ErrNotFound)&&!errors.Is(e,ErrConflict){t.Fatal(e)}}
    if wins!=1{t.Fatalf("expected exactly one claimant, got %d",wins)}
}
