// Package trust contains the TrustHandshake profile and authorization workspace.
package trust

import (
    "crypto/rand"
    "crypto/sha256"
    "crypto/subtle"
    "encoding/base32"
    "net/mail"
    "database/sql"
    _ "embed"
    "encoding/base64"
    "encoding/hex"
    "encoding/json"
    "errors"
    "fmt"
    "path/filepath"
    "sort"
    "strings"
    "time"

    _ "modernc.org/sqlite"
)

//go:embed schema.sql
var schema string

var (
    ErrNotFound = errors.New("not found")
    ErrConflict = errors.New("state has changed; refresh and try again")
    ErrInvalid = errors.New("invalid input")
    ErrProof = errors.New("verification failed or locked")
)

var FieldNames = []string{"name", "title", "organization", "bio", "email", "phone", "website", "linkedin", "github", "research", "credentials"}

type Profile map[string]string

type Connection struct {
    ID string `json:"id"`
    Recipient string `json:"recipient"`
    RecipientEmail string `json:"recipient_email"`
    VerificationMethod string `json:"verification_method"`
    VerifiedAt int64 `json:"verified_at"`
    Status string `json:"status"`
    Version int `json:"version"`
    Fields []string `json:"fields"`
    ExpiresAt int64 `json:"expires_at"`
    CreatedAt int64 `json:"created_at"`
}

type Event struct {
    ID int64 `json:"id"`
    ConnectionID string `json:"connection_id"`
    Recipient string `json:"recipient"`
    Version int `json:"version"`
    Field string `json:"field"`
    Decision string `json:"decision"`
    Reason string `json:"reason"`
    CreatedAt int64 `json:"created_at"`
    CurrentVersion int `json:"current_version"`
    CurrentDecision string `json:"current_decision"`
    CurrentReason string `json:"current_reason"`
}

type Card struct {
    Status string `json:"status"`
    Version int `json:"version"`
    Fields Profile `json:"fields"`
    Decisions map[string]string `json:"decisions"`
}

type Store struct { db *sql.DB }

func Open(dataDir string) (*Store, error) {
    db, err := sql.Open("sqlite", filepath.Join(dataDir, "trusthandshake.db"))
    if err != nil { return nil, err }
    // Single connection keeps the connection-scoped SQLite foreign-key setting.
    db.SetMaxOpenConns(1)
    if _, err = db.Exec(schema); err != nil { db.Close(); return nil, err }
    if _, err = db.Exec("INSERT OR IGNORE INTO owner_profile(id, fields_json, updated_at) VALUES(1, '{}', ?)", time.Now().Unix()); err != nil { db.Close(); return nil, err }
    return &Store{db}, nil
}
func (s *Store) Close() error { return s.db.Close() }

func token() (string, error) {
    b := make([]byte, 32)
    if _, err := rand.Read(b); err != nil { return "", err }
    return base64.RawURLEncoding.EncodeToString(b), nil
}
func digest(value string) string {
    sum := sha256.Sum256([]byte(value)); return hex.EncodeToString(sum[:])
}
func knownField(f string) bool {
    for _, name := range FieldNames { if f == name { return true } }
    return false
}
func normalizeFields(fields []string) ([]string, error) {
    if len(fields) > len(FieldNames) { return nil, ErrInvalid }
    set := map[string]bool{}
    for _, f := range fields { if !knownField(f) { return nil, ErrInvalid }; set[f] = true }
    out := make([]string, 0, len(set))
    for f := range set { out = append(out, f) }; sort.Strings(out)
    return out, nil
}
func (s *Store) Profile() (Profile, error) {return s.ProfileFor("")}
func (s *Store) ProfileFor(account string) (Profile, error) {
    var raw string
    var err error
    if account==""{err=s.db.QueryRow("SELECT fields_json FROM owner_profile WHERE id=1").Scan(&raw)}else{err=s.db.QueryRow("SELECT fields_json FROM member_profiles WHERE account_id=?",account).Scan(&raw)}
    if err!=nil{return nil,err}
    var p Profile
    if err := json.Unmarshal([]byte(raw), &p); err != nil { return nil, err }
    return p, nil
}
func (s *Store) SaveProfile(p Profile) error {return s.SaveProfileFor("",p)}
func (s *Store) SaveProfileFor(account string,p Profile) error {
    if strings.TrimSpace(p["name"]) == "" || len(p) > len(FieldNames) { return ErrInvalid }
    for k, v := range p {
        if !knownField(k) || len(v) > 2000 { return ErrInvalid }
        p[k] = strings.TrimSpace(v)
    }
    raw, err := json.Marshal(p); if err != nil { return err }
    if account==""{_,err=s.db.Exec("UPDATE owner_profile SET fields_json=?,updated_at=? WHERE id=1",string(raw),time.Now().Unix())}else{_,err=s.db.Exec("UPDATE member_profiles SET fields_json=?,updated_at=? WHERE account_id=?",string(raw),time.Now().Unix(),account)}
    return err
}

func (s *Store) NewInvitation(fields []string, ttlHours int) (string, string, error) {
    id, secret, _, err := s.NewIdentityInvitation(fields,ttlHours,"self_reported","")
    return id, secret, err
}

// NewIdentityInvitation creates a QR invitation and an independent possession proof.
// The email mode binds the invitation to an owner-designated mailbox. In-person
// pairing proves possession of the separately shared code, not personal identity.
func (s *Store) NewIdentityInvitation(fields []string, ttlHours int, method, email string) (string, string, string, error) {return s.NewIdentityInvitationFor("",fields,ttlHours,method,email)}
func (s *Store) NewIdentityInvitationFor(account string,fields []string, ttlHours int, method, email string) (string, string, string, error) {return s.newIdentityInvitation(account,"",fields,ttlHours,method,email)}
func (s *Store) newIdentityInvitation(account,tagID string,fields []string, ttlHours int, method, email string) (string, string, string, error) {
    if tagID!=""&&(account==""||len(tagID)!=43){return "","","",ErrNotFound}
    if account!="" && method=="self_reported"{return "","","",ErrInvalid}
    if method!="self_reported" && method!="pairing" && method!="email" {return "","","",ErrInvalid}
    email = strings.TrimSpace(email)
    if method=="email" { if !validMailbox(email) {return "","","",ErrInvalid} } else if email!="" {return "","","",ErrInvalid}
    code := ""
    if method!="self_reported" {
        var raw [10]byte
        if _,err:=rand.Read(raw[:]);err!=nil{return "","","",err}
        code=base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])
    }
    fields, err := normalizeFields(fields)
    if err != nil || len(fields)==0 || ttlHours < 1 || ttlHours > 720 { return "", "", "", ErrInvalid }
    p, err := s.ProfileFor(account); if err != nil { return "", "", "", err }
    if strings.TrimSpace(p["name"]) == "" { return "", "", "", ErrInvalid }
    id, err := token(); if err != nil { return "", "", "", err }
    secret, err := token(); if err != nil { return "", "", "", err }
    now := time.Now().Unix(); expires := now+int64(ttlHours)*3600
    raw, err := json.Marshal(fields); if err != nil { return "", "", "", err }
    tx, err := s.db.Begin(); if err != nil { return "", "", "", err }; defer tx.Rollback()
    // Check tag ownership and revoke only its previous unclaimed handout.
    // All writes below, including activation, are in this same transaction.
    if tagID!="" {
        var previous string
        err=tx.QueryRow("SELECT COALESCE(active_connection_id,'') FROM member_tags WHERE id=? AND owner_id=?",tagID,account).Scan(&previous)
        if errors.Is(err,sql.ErrNoRows){return "","","",ErrNotFound};if err!=nil{return "","","",err}
        if previous!=""{if _,err=tx.Exec("UPDATE connections SET status='revoked' WHERE id=? AND status='invited' AND EXISTS (SELECT 1 FROM member_connections WHERE connection_id=connections.id AND owner_id=?)",previous,account);err!=nil{return "","","",err}}
    }
    _, err = tx.Exec("INSERT INTO connections(id,invitation_hash,invite_expires_at,status,current_version,created_at) VALUES(?,?,?,'invited',1,?)", id,digest(secret),expires,now)
    if err != nil { return "", "", "", err }
    _, err = tx.Exec("INSERT INTO grant_versions(connection_id,version,fields_json,expires_at,created_at) VALUES(?,1,?,?,?)",id,string(raw),expires,now)
    if err != nil { return "", "", "", err }
    if account!="" {if _,err=tx.Exec("INSERT INTO member_connections(connection_id,owner_id) VALUES(?,?)",id,account);err!=nil{return "","","",err}}
    if method!="self_reported" {
        if _,err=tx.Exec("INSERT INTO invitation_proofs(connection_id,method,code_hash,expected_email) VALUES(?,?,?,?)",id,method,digest(id+":"+code),email);err!=nil{return "","","",err}
    }
    if tagID!="" {
        if _,err=tx.Exec("INSERT INTO member_tag_handouts(tag_id,connection_id,created_at) VALUES(?,?,?)",tagID,id,now);err!=nil{return "","","",err}
        res,err:=tx.Exec("UPDATE member_tags SET enabled=1,active_connection_id=? WHERE id=? AND owner_id=?",id,tagID,account);if err!=nil{return "","","",err};n,err:=res.RowsAffected();if err!=nil||n!=1{return "","","",ErrConflict}
    }
    if err = tx.Commit(); err != nil { return "", "", "", err }
    return id, secret, code, nil
}

// Claim consumes an invitation on an explicit POST, never on a URL preview.
func validMailbox(email string) bool {
    if len(email)>254 || strings.ContainsAny(email,"\r\n") {return false}
    a,err:=mail.ParseAddress(email)
    return err==nil && a.Address==email && a.Name=="" && strings.Contains(email,"@")
}
func (s *Store) Claim(secret, name, email string) (string, error) { return s.ClaimWithProof(secret,name,email,"") }
func (s *Store) ClaimWithProof(secret,name,email,code string)(string,error){return s.claimFor("",secret,"","",name,email,code)}
// ClaimFor binds a new connection to a signed-in account, not a legacy bearer session.
func (s *Store) ClaimFor(account,secret,email,code string)(string,error){
    if account==""{return "",ErrNotFound};var handle string
    if err:=s.db.QueryRow("SELECT handle FROM member_accounts WHERE id=?",account).Scan(&handle);err!=nil{return "",err}
    return s.claimFor(account,secret,"","",handle,email,code)
}
func (s *Store) claimFor(account,secret,tagID,handoutID,name,email,code string) (string, error) {
    name, email = strings.TrimSpace(name), strings.TrimSpace(email)
    if (tagID==""&&len(secret)!=43)||(tagID!=""&&(account==""||len(tagID)!=43||len(handoutID)!=43)) || name=="" || len(name)>160 || len(email)>320 || (email!="" && !strings.Contains(email,"@")) { return "", ErrInvalid }
    session, err := token(); if err != nil { return "", err }
    principal, err := token(); if err != nil { return "", err }
    tx, err := s.db.Begin(); if err != nil { return "", err }; defer tx.Rollback()
    now := time.Now().Unix()
    var id string
    if tagID!="" {
        // The client must bind its proof to the exact handout it inspected.
        // A stale tap page must never consume or lock a replacement handout.
        err=tx.QueryRow("SELECT c.id FROM member_tags t JOIN member_tag_handouts h ON h.tag_id=t.id AND h.connection_id=t.active_connection_id JOIN connections c ON c.id=h.connection_id JOIN member_connections m ON m.connection_id=c.id AND m.owner_id=t.owner_id WHERE t.id=? AND t.enabled=1 AND t.owner_id<>? AND c.id=? AND c.status='invited' AND c.invite_expires_at>? AND m.recipient_account_id IS NULL",tagID,account,handoutID,now).Scan(&id)
    } else {
    err = tx.QueryRow("SELECT c.id FROM connections c LEFT JOIN member_connections m ON m.connection_id=c.id WHERE c.invitation_hash=? AND NOT EXISTS (SELECT 1 FROM member_tag_handouts h WHERE h.connection_id=c.id) AND c.status='invited' AND c.invite_expires_at>? AND ((?='' AND m.connection_id IS NULL) OR (?<>'' AND m.owner_id<>? AND m.recipient_account_id IS NULL))", digest(secret),now,account,account,account).Scan(&id)
    }
    if errors.Is(err,sql.ErrNoRows) { return "", ErrNotFound }; if err != nil { return "",err }
    var method, hash, expected string; var attempts int
    err=tx.QueryRow("SELECT method,code_hash,expected_email,failed_attempts FROM invitation_proofs WHERE connection_id=?",id).Scan(&method,&hash,&expected,&attempts)
    if err!=nil && !errors.Is(err,sql.ErrNoRows){return "",err}
    if err==nil {
        if attempts>=5 {return "",ErrProof}
        normalized:=strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(code),"-",""))
        correct:=len(normalized)==16 && subtle.ConstantTimeCompare([]byte(digest(id+":"+normalized)),[]byte(hash))==1
        if method=="email" && email!=expected {correct=false}
        if !correct {
            if _,err=tx.Exec("UPDATE invitation_proofs SET failed_attempts=failed_attempts+1 WHERE connection_id=?",id);err!=nil{return "",err}
            if err=tx.Commit();err!=nil{return "",err};return "",ErrProof
        }
        if _,err=tx.Exec("UPDATE invitation_proofs SET verified_at=?,code_hash='' WHERE connection_id=?",now,id);err!=nil{return "",err}
    }
    if _,err=tx.Exec("INSERT INTO principals(id,kind,display_name,contact_email,created_at) VALUES(?,'human',?,?,?)",principal,name,email,now);err!=nil {return "",err}
    var sessionHash any=digest(session)
    if account!=""{
        sessionHash=nil
        result,err:=tx.Exec("UPDATE member_connections SET recipient_account_id=? WHERE connection_id=? AND recipient_account_id IS NULL AND owner_id<>?",account,id,account);if err!=nil{return "",err};n,err:=result.RowsAffected();if err!=nil||n!=1{return "",ErrConflict}
    }
    res,err:=tx.Exec("UPDATE connections SET status='pending',recipient_id=?,session_hash=? WHERE id=? AND status='invited' AND invite_expires_at>?",principal,sessionHash,id,now)
    if err!=nil{return "",err}; n,err:=res.RowsAffected();if err!=nil{return "",err};if n!=1{return "",ErrConflict}
    if err=tx.Commit();err!=nil{return "",err};if account!=""{return id,nil};return session,nil
}
func (s *Store) Decide(id, decision string) error {return s.DecideFor("",id,decision)}
func (s *Store) DecideFor(account,id, decision string) error {
    var query string
    switch decision {
    case "approve": query="UPDATE connections SET status='active' WHERE id=? AND status='pending' AND invite_expires_at>? AND NOT EXISTS (SELECT 1 FROM invitation_proofs v WHERE v.connection_id=connections.id AND v.verified_at=0)"
    case "decline": query="UPDATE connections SET status='declined' WHERE id=? AND status='pending' AND invite_expires_at>?"
    case "revoke": query="UPDATE connections SET status='revoked' WHERE id=? AND status IN ('active','pending','invited') AND invite_expires_at>?"
    default: return ErrInvalid
    }
    query+=" AND COALESCE((SELECT owner_id FROM member_connections WHERE connection_id=connections.id),'')=?"
    res,err:=s.db.Exec(query,id,time.Now().Unix(),account);if err!=nil{return err};n,err:=res.RowsAffected();if err!=nil{return err};if n!=1{return ErrConflict};return nil
}
func (s *Store) NewGrant(id string,expected int,fields []string)error{return s.NewGrantFor("",id,expected,fields)}
func (s *Store) NewGrantFor(account,id string, expected int, fields []string) error {
    fields,err:=normalizeFields(fields);if err!=nil{return err}
    raw,err:=json.Marshal(fields);if err!=nil{return err}
    tx,err:=s.db.Begin();if err!=nil{return err};defer tx.Rollback()
    var version int;var expires int64;var oldRaw string
    err=tx.QueryRow("SELECT c.current_version,g.expires_at,g.fields_json FROM connections c JOIN grant_versions g ON g.connection_id=c.id AND g.version=c.current_version WHERE c.id=? AND c.status IN ('active','pending','invited') AND COALESCE((SELECT owner_id FROM member_connections WHERE connection_id=c.id),'')=?",id,account).Scan(&version,&expires,&oldRaw)
    if errors.Is(err,sql.ErrNoRows){return ErrNotFound};if err!=nil{return err};if version!=expected||expires<=time.Now().Unix(){return ErrConflict}
    // Reductions are safe for an existing recipient; an expansion requires a new invitation.
    var old []string
    if err=json.Unmarshal([]byte(oldRaw),&old);err!=nil{return err}
    oldSet:=map[string]bool{};for _,f:=range old{oldSet[f]=true}
    for _,f:=range fields{if !oldSet[f]{return ErrInvalid}}
    _,err=tx.Exec("INSERT INTO grant_versions(connection_id,version,fields_json,expires_at,created_at) VALUES(?,?,?,?,?)",id,version+1,string(raw),expires,time.Now().Unix());if err!=nil{return err}
    res,err:=tx.Exec("UPDATE connections SET current_version=? WHERE id=? AND current_version=?",version+1,id,version);if err!=nil{return err};n,err:=res.RowsAffected();if err!=nil{return err};if n!=1{return ErrConflict}
    return tx.Commit()
}
func policyDecision(status string, expires, at int64, fields []string, field string) (string,string) {
    if status!="active" { return "deny","connection_"+status }
    if at>=expires { return "deny","grant_expired" }
    for _,f:=range fields{if f==field{return "allow","field_granted"}}
    return "deny","field_not_granted"
}

// ReadCard evaluates the latest grant, reads the current profile, and stores metadata
// for the authorization decisions in the same database transaction.
func (s *Store) ReadCard(session string, requested []string) (Card,error) {return s.readCardFor("",session,requested)}
func (s *Store) ReadMemberCard(account,id string,requested []string)(Card,error){if account==""{return Card{},ErrNotFound};return s.readCardFor(account,id,requested)}
func (s *Store) readCardFor(account, session string, requested []string) (Card,error) {
    out:=Card{Fields:Profile{},Decisions:map[string]string{}}
    if len(session)!=43 { return out,ErrNotFound }
    if len(requested)==0 {requested=FieldNames}
    requested,err:=normalizeFields(requested);if err!=nil{return out,err}
    tx,err:=s.db.Begin();if err!=nil{return out,err};defer tx.Rollback()
    var id,recipient,raw,profileRaw,owner string;var expires int64
    err=tx.QueryRow("SELECT c.id,c.recipient_id,c.status,c.current_version,g.fields_json,g.expires_at,COALESCE(m.owner_id,'') FROM connections c JOIN grant_versions g ON g.connection_id=c.id AND g.version=c.current_version LEFT JOIN member_connections m ON m.connection_id=c.id WHERE ((?='' AND c.session_hash=? AND m.connection_id IS NULL) OR (?<>'' AND c.id=? AND m.recipient_account_id=?))",account,digest(session),account,session,account).Scan(&id,&recipient,&out.Status,&out.Version,&raw,&expires,&owner)
    if errors.Is(err,sql.ErrNoRows){return out,ErrNotFound};if err!=nil{return out,err}
    now:=time.Now().Unix()
    
    var allowed []string;if err=json.Unmarshal([]byte(raw),&allowed);err!=nil{return out,err}
    if owner==""{err=tx.QueryRow("SELECT fields_json FROM owner_profile WHERE id=1").Scan(&profileRaw)}else{err=tx.QueryRow("SELECT fields_json FROM member_profiles WHERE account_id=?",owner).Scan(&profileRaw)};if err!=nil{return out,err}
    var profile Profile;if err=json.Unmarshal([]byte(profileRaw),&profile);err!=nil{return out,err}
    for _,f:=range requested{
        decision,reason:=policyDecision(out.Status,expires,now,allowed,f);out.Decisions[f]=decision
        if decision=="allow" { if value:=profile[f];value!="" {out.Fields[f]=value} }
        _,err=tx.Exec("INSERT INTO access_events(connection_id,recipient_id,grant_version,field,action,decision,reason,created_at) VALUES(?,?,?,?,'read',?,?,?)",id,recipient,out.Version,f,decision,reason,now);if err!=nil{return out,err}
    }
    if err=tx.Commit();err!=nil{return Card{},err};if now>=expires && (out.Status=="active" || out.Status=="pending") {out.Status="expired"};return out,nil
}
func (s *Store) Connections() ([]Connection,error) {return s.ConnectionsFor("")}
func (s *Store) ConnectionsFor(account string) ([]Connection,error) {
    rows,err:=s.db.Query("SELECT c.id,COALESCE(p.display_name,''),COALESCE(p.contact_email,''),c.status,c.current_version,g.fields_json,g.expires_at,c.created_at,COALESCE(v.method,'self_reported'),COALESCE(v.verified_at,0) FROM connections c JOIN grant_versions g ON g.connection_id=c.id AND g.version=c.current_version LEFT JOIN principals p ON p.id=c.recipient_id LEFT JOIN invitation_proofs v ON v.connection_id=c.id LEFT JOIN member_connections m ON m.connection_id=c.id WHERE COALESCE(m.owner_id,'')=? ORDER BY c.created_at DESC,c.id LIMIT 200",account);if err!=nil{return nil,err};defer rows.Close()
    result:=[]Connection{};now:=time.Now().Unix()
    for rows.Next(){var c Connection;var raw string;if err=rows.Scan(&c.ID,&c.Recipient,&c.RecipientEmail,&c.Status,&c.Version,&raw,&c.ExpiresAt,&c.CreatedAt,&c.VerificationMethod,&c.VerifiedAt);err!=nil{return nil,err};if err=json.Unmarshal([]byte(raw),&c.Fields);err!=nil{return nil,err};if c.ExpiresAt<=now&&(c.Status=="active"||c.Status=="pending"||c.Status=="invited"){c.Status="expired"};result=append(result,c)}
    return result,rows.Err()
}
func (s *Store) Replay() ([]Event,error) {return s.ReplayFor("")}
func (s *Store) ReplayFor(account string) ([]Event,error) {
    rows,err:=s.db.Query("SELECT e.id,e.connection_id,p.display_name,e.grant_version,e.field,e.decision,e.reason,e.created_at,c.current_version,c.status,g.fields_json,g.expires_at FROM access_events e JOIN principals p ON p.id=e.recipient_id JOIN connections c ON c.id=e.connection_id JOIN grant_versions g ON g.connection_id=c.id AND g.version=c.current_version LEFT JOIN member_connections m ON m.connection_id=c.id WHERE COALESCE(m.owner_id,'')=? ORDER BY e.id DESC LIMIT 300",account);if err!=nil{return nil,err};defer rows.Close()
    result:=[]Event{};now:=time.Now().Unix()
    for rows.Next(){var e Event;var status,raw string;var exp int64;if err=rows.Scan(&e.ID,&e.ConnectionID,&e.Recipient,&e.Version,&e.Field,&e.Decision,&e.Reason,&e.CreatedAt,&e.CurrentVersion,&status,&raw,&exp);err!=nil{return nil,err};var fields []string;if err=json.Unmarshal([]byte(raw),&fields);err!=nil{return nil,fmt.Errorf("invalid stored grant: %w",err)};e.CurrentDecision,e.CurrentReason=policyDecision(status,exp,now,fields,e.Field);result=append(result,e)}
    return result,rows.Err()
}

// InvitationMethod discloses only the required proof type, never the email or code.
func (s *Store) InvitationMethod(secret string) (string,error) {
    if len(secret)!=43{return "",ErrNotFound}
    var method string
    err:=s.db.QueryRow("SELECT COALESCE(v.method,'self_reported') FROM connections c LEFT JOIN invitation_proofs v ON v.connection_id=c.id WHERE c.invitation_hash=? AND c.status='invited' AND c.invite_expires_at>? AND NOT EXISTS (SELECT 1 FROM member_connections m WHERE m.connection_id=c.id)",digest(secret),time.Now().Unix()).Scan(&method)
    if errors.Is(err,sql.ErrNoRows){return "",ErrNotFound};return method,err
}
