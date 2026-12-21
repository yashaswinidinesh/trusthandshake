package trust

import (
 "database/sql"
 "encoding/json"
 "errors"
 "time"

 "github.com/villatux/share-contact/internal/delegation"
)

// These are real member policy records, never profile values. The lab simulates
// an agent acting for each of two different, bound member recipients.
type labConnection struct {
 ID string `json:"id"`
 Recipient string `json:"recipient"`
 Grant delegation.Grant `json:"grant"`
}

func(s *Store) labConnections(owner string)([]labConnection,error){
 rows,err:=s.db.Query(`SELECT c.id,a.handle,c.current_version,c.status,g.fields_json,g.expires_at
 FROM member_connections m JOIN member_accounts a ON a.id=m.recipient_account_id
 JOIN connections c ON c.id=m.connection_id JOIN grant_versions g ON g.connection_id=c.id AND g.version=c.current_version
 WHERE m.owner_id=? ORDER BY c.created_at DESC,c.id LIMIT 200`,owner)
 if err!=nil{return nil,err};defer rows.Close()
 out:=[]labConnection{};now:=time.Now().Unix()
 for rows.Next(){var c labConnection;var status,raw string;var expires int64
  if err=rows.Scan(&c.ID,&c.Recipient,&c.Grant.Version,&status,&raw,&expires);err!=nil{return nil,err}
  if err=json.Unmarshal([]byte(raw),&c.Grant.Fields);err!=nil{return nil,err}
  c.Grant.Active=status=="active"&&expires>now;out=append(out,c)
 };return out,rows.Err()
}

func(s *Store) labGrantPair(owner,source,destination string)(delegation.Grant,delegation.Grant,error){
 var a,b delegation.Grant
 if owner==""||len(source)!=43||len(destination)!=43||source==destination{return a,b,ErrInvalid}
 tx,err:=s.db.Begin();if err!=nil{return a,b,err};defer tx.Rollback()
 now:=time.Now().Unix()
 read:=func(id string,g *delegation.Grant)(string,error){
  var recipient,status,raw string;var expires int64
  err:=tx.QueryRow(`SELECT m.recipient_account_id,c.current_version,c.status,g.fields_json,g.expires_at
   FROM member_connections m JOIN connections c ON c.id=m.connection_id
   JOIN grant_versions g ON g.connection_id=c.id AND g.version=c.current_version
   WHERE m.owner_id=? AND c.id=? AND m.recipient_account_id IS NOT NULL`,owner,id).Scan(&recipient,&g.Version,&status,&raw,&expires)
  if errors.Is(err,sql.ErrNoRows){return "",ErrNotFound};if err!=nil{return "",err}
  if err=json.Unmarshal([]byte(raw),&g.Fields);err!=nil{return "",err}
  g.Active=status=="active"&&expires>now;return recipient,nil
 }
 ra,err:=read(source,&a);if err!=nil{return a,b,err}
 rb,err:=read(destination,&b);if err!=nil{return a,b,err}
 if ra==rb{return a,b,ErrInvalid}
 return a,b,tx.Commit()
}
