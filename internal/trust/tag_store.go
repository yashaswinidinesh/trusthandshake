package trust

import (
    "database/sql"
    "errors"
    "strings"
    "time"
)

// MemberTag is owner-only inventory. The tag's public URL carries only its id.
// A handout is independent of the physical tag after its single claim.
type MemberTag struct {
    ID string `json:"id"`
    Label string `json:"label"`
    Enabled bool `json:"enabled"`
    ActiveConnectionID string `json:"active_connection_id"`
    Status string `json:"status"`
    ExpiresAt int64 `json:"expires_at"`
    CreatedAt int64 `json:"created_at"`
}
type TagHandout struct {
    ID string `json:"id"`
    Recipient string `json:"recipient"`
    Status string `json:"status"`
    Version int `json:"version"`
    CreatedAt int64 `json:"created_at"`
    ExpiresAt int64 `json:"expires_at"`
}
type TapInvitation struct {
    HandoutID string `json:"handout_id"`
    Method string `json:"verification_method"`
}
func tagState(enabled bool,status string,expires int64)string {
    if !enabled{return "disabled"}
    if status==""{return "idle"}
    if status=="invited" && expires<=time.Now().Unix(){return "expired"}
    if status=="invited"{return "ready"}
    if status=="pending"||status=="active"{return "claimed"}
    return status
}
func (s *Store) CreateMemberTag(account,label string)(MemberTag,error){
    label=strings.TrimSpace(label);if account==""||label==""||len(label)>100{return MemberTag{},ErrInvalid}
    id,err:=token();if err!=nil{return MemberTag{},err};now:=time.Now().Unix()
    // Keep per-member inventory bounded; no public discovery endpoint.
    res,err:=s.db.Exec("INSERT INTO member_tags(id,owner_id,label,created_at) SELECT ?,?,?,? WHERE (SELECT COUNT(*) FROM member_tags WHERE owner_id=?)<100",id,account,label,now,account);if err!=nil{return MemberTag{},err};n,err:=res.RowsAffected();if err!=nil{return MemberTag{},err};if n!=1{return MemberTag{},ErrConflict}
    return MemberTag{ID:id,Label:label,Status:"disabled",CreatedAt:now},nil
}
func (s *Store) MemberTags(account string)([]MemberTag,error){
    if account==""{return nil,ErrNotFound}
    rows,err:=s.db.Query("SELECT t.id,t.label,t.enabled,COALESCE(c.id,''),COALESCE(c.status,''),COALESCE(c.invite_expires_at,0),t.created_at FROM member_tags t LEFT JOIN connections c ON c.id=t.active_connection_id WHERE t.owner_id=? ORDER BY t.created_at DESC,t.id LIMIT 100",account);if err!=nil{return nil,err};defer rows.Close()
    result:=[]MemberTag{};for rows.Next(){var t MemberTag;var enabled int;var status string;if err=rows.Scan(&t.ID,&t.Label,&enabled,&t.ActiveConnectionID,&status,&t.ExpiresAt,&t.CreatedAt);err!=nil{return nil,err};t.Enabled=enabled==1;t.Status=tagState(t.Enabled,status,t.ExpiresAt);result=append(result,t)};return result,rows.Err()
}
func (s *Store) MemberTagHistory(account,tagID string)([]TagHandout,error){
    if account==""||len(tagID)!=43{return nil,ErrNotFound};var exists int
    if err:=s.db.QueryRow("SELECT 1 FROM member_tags WHERE id=? AND owner_id=?",tagID,account).Scan(&exists);errors.Is(err,sql.ErrNoRows){return nil,ErrNotFound}else if err!=nil{return nil,err}
    rows,err:=s.db.Query("SELECT c.id,COALESCE(p.display_name,''),c.status,c.current_version,h.created_at,g.expires_at FROM member_tag_handouts h JOIN member_tags t ON t.id=h.tag_id JOIN member_connections m ON m.connection_id=h.connection_id AND m.owner_id=t.owner_id JOIN connections c ON c.id=h.connection_id JOIN grant_versions g ON g.connection_id=c.id AND g.version=c.current_version LEFT JOIN principals p ON p.id=c.recipient_id WHERE t.id=? AND t.owner_id=? ORDER BY h.created_at DESC,c.id LIMIT 100",tagID,account);if err!=nil{return nil,err};defer rows.Close();result:=[]TagHandout{}
    for rows.Next(){var h TagHandout;if err=rows.Scan(&h.ID,&h.Recipient,&h.Status,&h.Version,&h.CreatedAt,&h.ExpiresAt);err!=nil{return nil,err};if h.ExpiresAt<=time.Now().Unix()&&(h.Status=="active"||h.Status=="pending"||h.Status=="invited"){h.Status="expired"};result=append(result,h)};return result,rows.Err()
}
func (s *Store) ArmMemberTag(account,tagID string,fields []string,ttl int,method,email string)(string,string,error){
    if account==""||len(tagID)!=43{return "","",ErrNotFound}
    if method!="pairing"&&method!="email"{return "","",ErrInvalid}
    id,_,code,err:=s.newIdentityInvitation(account,tagID,fields,ttl,method,email);return id,code,err
}
func (s *Store) DisableMemberTag(account,tagID string,revokeAll bool)error{
    if account==""||len(tagID)!=43{return ErrNotFound};tx,err:=s.db.Begin();if err!=nil{return err};defer tx.Rollback();var active string
    err=tx.QueryRow("SELECT COALESCE(active_connection_id,'') FROM member_tags WHERE id=? AND owner_id=?",tagID,account).Scan(&active);if errors.Is(err,sql.ErrNoRows){return ErrNotFound};if err!=nil{return err}
    if revokeAll {
        if _,err=tx.Exec("UPDATE connections SET status='revoked' WHERE status IN ('invited','pending','active') AND id IN (SELECT h.connection_id FROM member_tag_handouts h JOIN member_connections m ON m.connection_id=h.connection_id WHERE h.tag_id=? AND m.owner_id=?)",tagID,account);err!=nil{return err}
    } else {
    if active!=""{if _,err=tx.Exec("UPDATE connections SET status='revoked' WHERE id=? AND status='invited' AND EXISTS (SELECT 1 FROM member_connections WHERE connection_id=connections.id AND owner_id=?)",active,account);err!=nil{return err}}
    }
    if _,err=tx.Exec("UPDATE member_tags SET enabled=0 WHERE id=? AND owner_id=?",tagID,account);err!=nil{return err};return tx.Commit()
}
func (s *Store) MemberTapInvitation(account,tagID string)(TapInvitation,error){
    if account==""||len(tagID)!=43{return TapInvitation{},ErrNotFound};var info TapInvitation
    err:=s.db.QueryRow("SELECT c.id,v.method FROM member_tags t JOIN member_tag_handouts h ON h.tag_id=t.id AND h.connection_id=t.active_connection_id JOIN member_connections m ON m.connection_id=h.connection_id AND m.owner_id=t.owner_id JOIN connections c ON c.id=h.connection_id JOIN invitation_proofs v ON v.connection_id=c.id WHERE t.id=? AND t.enabled=1 AND t.owner_id<>? AND c.status='invited' AND c.invite_expires_at>? AND m.recipient_account_id IS NULL",tagID,account,time.Now().Unix()).Scan(&info.HandoutID,&info.Method)
    if errors.Is(err,sql.ErrNoRows){return TapInvitation{},ErrNotFound};return info,err
}
func (s *Store) ClaimMemberTag(account,tagID,handoutID,email,code string)(string,error){
    if account==""{return "",ErrNotFound};var handle string
    if err:=s.db.QueryRow("SELECT handle FROM member_accounts WHERE id=?",account).Scan(&handle);err!=nil{return "",err}
    return s.claimFor(account,"",tagID,handoutID,handle,email,code)
}
