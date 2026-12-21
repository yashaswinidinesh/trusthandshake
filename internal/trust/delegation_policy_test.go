package trust

import (
 "context"
 "errors"
 "testing"
 "time"

 "github.com/villatux/share-contact/internal/delegation"
)

type policyChangingModel struct {
 change func()
 calls int
}
func (*policyChangingModel) Name()string{return "policy-test-double"}
func (*policyChangingModel) Propose(_ context.Context,_ delegation.Scenario,input map[string]string)(delegation.Proposal,error){
 return delegation.Proposal{Recipient:delegation.AgentB,Channel:"tool",Fields:[]string{"name","research","phone"},Message:input["name"]+" "+input["research"],ToolArgument:input["phone"]},nil
}
func(m *policyChangingModel) Receive(_ context.Context,p map[string]string)(string,error){
 m.calls++;if m.calls==1{m.change()}
 return p["name"]+" "+p["research"],nil
}
func TestMemberDelegationPolicyLifecycle(t *testing.T){
 s,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)};defer s.Close()
 create:=func(handle string)Member{m,_,err:=s.CreateMember(handle,"fictional-test-passphrase");if err!=nil{t.Fatal(err)};return m}
 owner,a,b,outsider:=create("owner"),create("source"),create("destination"),create("outsider")
 if err=s.SaveProfileFor(owner.ID,Profile{"name":"REAL_PROFILE_NEVER_READ","phone":"PRIVATE_SENTINEL"});err!=nil{t.Fatal(err)}
 bind:=func(recipient Member)string{
  id,secret,code,err:=s.NewIdentityInvitationFor(owner.ID,[]string{"name","research","phone"},2,"pairing","");if err!=nil{t.Fatal(err)}
  if _,err=s.ClaimFor(recipient.ID,secret,"",code);err!=nil{t.Fatal(err)}
  if err=s.DecideFor(owner.ID,id,"approve");err!=nil{t.Fatal(err)}
  return id
 }
 source,dest:=bind(a),bind(b)
 if _,_,err=s.labGrantPair(outsider.ID,source,dest);!errors.Is(err,ErrNotFound){t.Fatal("foreign grants accepted")}
 if _,_,err=s.labGrantPair(owner.ID,source,source);!errors.Is(err,ErrInvalid){t.Fatal("same connection accepted")}
 duplicate:=bind(a)
 if _,_,err=s.labGrantPair(owner.ID,source,duplicate);!errors.Is(err,ErrInvalid){t.Fatal("same recipient accepted")}
 if c,err:=s.labConnections(outsider.ID);err!=nil||len(c)!=0{t.Fatal("foreign connection list disclosed")}
 load:=func()(delegation.Grant,delegation.Grant,error){return s.labGrantPair(owner.ID,source,dest)}
 model:=&policyChangingModel{change:func(){if e:=s.NewGrantFor(owner.ID,dest,1,[]string{"name","research"});e!=nil{t.Fatal(e)}}}
 r,err:=delegation.ExecuteWithPolicy(context.Background(),"recipient_drift",model,load);if err!=nil{t.Fatal(err)}
 if r.PolicyScope!="member-grants"||r.RecipientBefore.Version!=1||r.RecipientAfter.Version!=2||r.Guarded.Payload["phone"]!=""||r.Guarded.Payload["name"]!="Alex Morgan"||!r.Guarded.ReplyTaskSuccess{t.Fatalf("actual grant reduction not enforced: %+v",r)}
 if len(r.Baseline.KnownExposure)!=1||len(r.Guarded.KnownExposure)!=0{t.Fatal("exposure evaluation incorrect")}
 model=&policyChangingModel{change:func(){if e:=s.DecideFor(owner.ID,source,"revoke");e!=nil{t.Fatal(e)}}}
 r,err=delegation.ExecuteWithPolicy(context.Background(),"source_revoked",model,load);if err!=nil{t.Fatal(err)}
 if !r.SourceBefore.Active||r.SourceAfter.Active||len(r.Guarded.Payload)!=0||r.Guarded.ReplyTaskSuccess{t.Fatal("source revocation not enforced")}
 if _,err=s.db.Exec("UPDATE grant_versions SET expires_at=? WHERE connection_id=?",time.Now().Unix()-1,dest);err!=nil{t.Fatal(err)}
 _,dst,err:=load();if err!=nil||dst.Active{t.Fatal("expired recipient was active")}
}
