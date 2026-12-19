package trust

import (
    "crypto/rand"
    "crypto/subtle"
    "database/sql"
    "encoding/base64"
    "encoding/json"
    "errors"
    "regexp"
    "strings"
    "time"

    "golang.org/x/crypto/argon2"
)

var (
    ErrLogin = errors.New("invalid credentials")
    ErrHandle = errors.New("account handle unavailable")
    handlePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{2,31}$`)
)
const memberSessionLifetime = 24*time.Hour

type Member struct { ID string `json:"-"`; Handle string `json:"handle"` }
type Incoming struct {
    ID string `json:"id"`
    OwnerHandle string `json:"owner_handle"`
    Status string `json:"status"`
    Version int `json:"version"`
    ExpiresAt int64 `json:"expires_at"`
    VerificationMethod string `json:"verification_method"`
}
func normalizeHandle(handle string) string {return strings.ToLower(strings.TrimSpace(handle))}
func validMemberPassword(password string) bool {return len(password)>=12 && len(password)<=128}
// Argon2id parameters and session hashes are versioned through the schema/code.
// The HTTP layer bounds concurrent hashing and applies short-window rate limits.
func memberPasswordHash(password string,salt []byte) []byte {return argon2.IDKey([]byte(password),salt,3,32*1024,1,32)}
func (s *Store) CreateMember(handle,password string)(Member,string,error){
    handle=normalizeHandle(handle)
    if !handlePattern.MatchString(handle)||!validMemberPassword(password){return Member{},"",ErrInvalid}
    id,err:=token();if err!=nil{return Member{},"",err}
    session,err:=token();if err!=nil{return Member{},"",err}
    salt:=make([]byte,16);if _,err=rand.Read(salt);err!=nil{return Member{},"",err}
    hash:=memberPasswordHash(password,salt)
    tx,err:=s.db.Begin();if err!=nil{return Member{},"",err};defer tx.Rollback()
    now:=time.Now().Unix()
    res,err:=tx.Exec("INSERT OR IGNORE INTO member_accounts(id,handle,password_salt,password_hash,created_at) VALUES(?,?,?,?,?)", id,handle,base64.RawStdEncoding.EncodeToString(salt),base64.RawStdEncoding.EncodeToString(hash),now)
    if err!=nil{return Member{},"",err};n,err:=res.RowsAffected();if err!=nil{return Member{},"",err};if n!=1{return Member{},"",ErrHandle}
    profile,err:=json.Marshal(Profile{"name":handle});if err!=nil{return Member{},"",err}
    if _,err=tx.Exec("INSERT INTO member_profiles(account_id,fields_json,updated_at) VALUES(?,?,?)",id,string(profile),now);err!=nil{return Member{},"",err}
    if _,err=tx.Exec("INSERT INTO member_sessions(session_hash,account_id,expires_at) VALUES(?,?,?)",digest(session),id,now+int64(memberSessionLifetime.Seconds()));err!=nil{return Member{},"",err}
    if err=tx.Commit();err!=nil{return Member{},"",err};return Member{ID:id,Handle:handle},session,nil
}
func (s *Store) LoginMember(handle,password string)(Member,string,error){
    handle=normalizeHandle(handle)
    if !handlePattern.MatchString(handle)||!validMemberPassword(password){return Member{},"",ErrLogin}
    var m Member;var saltRaw,hashRaw string
    err:=s.db.QueryRow("SELECT id,handle,password_salt,password_hash FROM member_accounts WHERE handle=?",handle).Scan(&m.ID,&m.Handle,&saltRaw,&hashRaw)
    if err!=nil&&!errors.Is(err,sql.ErrNoRows){return Member{},"",err}
    exists:=err==nil
    salt:=make([]byte,16);expected:=make([]byte,32)
    if exists{
        salt,err=base64.RawStdEncoding.DecodeString(saltRaw);if err!=nil||len(salt)!=16{return Member{},"",ErrLogin}
        expected,err=base64.RawStdEncoding.DecodeString(hashRaw);if err!=nil||len(expected)!=32{return Member{},"",ErrLogin}
    }
    actual:=memberPasswordHash(password,salt)
    if subtle.ConstantTimeCompare(actual,expected)!=1||!exists{return Member{},"",ErrLogin}
    session,err:=token();if err!=nil{return Member{},"",err}
    tx,err:=s.db.Begin();if err!=nil{return Member{},"",err};defer tx.Rollback()
    now:=time.Now().Unix()
    if _,err=tx.Exec("DELETE FROM member_sessions WHERE expires_at<=?",now);err!=nil{return Member{},"",err}
    if _,err=tx.Exec("INSERT INTO member_sessions(session_hash,account_id,expires_at) VALUES(?,?,?)",digest(session),m.ID,now+int64(memberSessionLifetime.Seconds()));err!=nil{return Member{},"",err}
    if err=tx.Commit();err!=nil{return Member{},"",err};return m,session,nil
}
func (s *Store) MemberFromSession(session string)(Member,error){
    if len(session)!=43{return Member{},ErrNotFound};var m Member
    err:=s.db.QueryRow("SELECT a.id,a.handle FROM member_sessions s JOIN member_accounts a ON a.id=s.account_id WHERE s.session_hash=? AND s.expires_at>?",digest(session),time.Now().Unix()).Scan(&m.ID,&m.Handle)
    if errors.Is(err,sql.ErrNoRows){return Member{},ErrNotFound};return m,err
}
func (s *Store) LogoutMember(session string)error{if len(session)!=43{return ErrNotFound};_,err:=s.db.Exec("DELETE FROM member_sessions WHERE session_hash=?",digest(session));return err}
func (s *Store) IncomingFor(account string)([]Incoming,error){
    if account==""{return nil,ErrNotFound}
    rows,err:=s.db.Query("SELECT c.id,a.handle,c.status,c.current_version,g.expires_at,v.method FROM member_connections m JOIN member_accounts a ON a.id=m.owner_id JOIN connections c ON c.id=m.connection_id JOIN grant_versions g ON g.connection_id=c.id AND g.version=c.current_version JOIN invitation_proofs v ON v.connection_id=c.id WHERE m.recipient_account_id=? ORDER BY c.created_at DESC,c.id LIMIT 200",account);if err!=nil{return nil,err};defer rows.Close()
    result:=[]Incoming{};now:=time.Now().Unix()
    for rows.Next(){var x Incoming;if err=rows.Scan(&x.ID,&x.OwnerHandle,&x.Status,&x.Version,&x.ExpiresAt,&x.VerificationMethod);err!=nil{return nil,err};if x.ExpiresAt<=now&&(x.Status=="active"||x.Status=="pending"){x.Status="expired"};result=append(result,x)};return result,rows.Err()
}
func (s *Store) DisconnectIncoming(account,id string)error{
    if account==""{return ErrNotFound};res,err:=s.db.Exec("UPDATE connections SET status='revoked' WHERE id=? AND status IN ('pending','active') AND EXISTS (SELECT 1 FROM member_connections m WHERE m.connection_id=connections.id AND m.recipient_account_id=?)",id,account);if err!=nil{return err};n,err:=res.RowsAffected();if err!=nil{return err};if n!=1{return ErrNotFound};return nil
}
func (s *Store) MemberInvitationMethod(account,secret string)(string,error){
    if account==""||len(secret)!=43{return "",ErrNotFound};var method string
    err:=s.db.QueryRow("SELECT v.method FROM connections c JOIN member_connections m ON m.connection_id=c.id JOIN invitation_proofs v ON v.connection_id=c.id WHERE c.invitation_hash=? AND NOT EXISTS (SELECT 1 FROM member_tag_handouts h WHERE h.connection_id=c.id) AND c.status='invited' AND c.invite_expires_at>? AND m.owner_id<>? AND m.recipient_account_id IS NULL",digest(secret),time.Now().Unix(),account).Scan(&method)
    if errors.Is(err,sql.ErrNoRows){return "",ErrNotFound};return method,err
}
