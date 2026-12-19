package trust

import (
    "crypto/tls"
    "errors"
    "fmt"
    "net"
    "net/smtp"
    "os"
    "strings"
    "time"
)

// VerificationMailer is deliberately isolated from the authorization store.
// Tests use an injected in-memory delivery implementation, never a real mailbox.
type VerificationMailer interface { SendCode(to, code string) error }

type smtpVerificationMailer struct { addr, host, from, username, password string }

// MailerFromEnv enables email verification only with explicit TLS SMTP settings.
// No credential should be placed in source, default config, or logs.
func MailerFromEnv() (VerificationMailer,error) {
    addr:=strings.TrimSpace(os.Getenv("TRUST_SMTP_ADDR"))
    from:=strings.TrimSpace(os.Getenv("TRUST_SMTP_FROM"))
    user:=os.Getenv("TRUST_SMTP_USERNAME"); password:=os.Getenv("TRUST_SMTP_PASSWORD")
    if addr=="" && from=="" && user=="" && password=="" {return nil,nil}
    host,port,err:=net.SplitHostPort(addr)
    if err!=nil || host=="" || port!="465" || !validMailbox(from) || user=="" || password=="" {return nil,errors.New("invalid TLS SMTP configuration; expected host:465, sender, username and password")}
    return &smtpVerificationMailer{addr,host,from,user,password},nil
}
func groupCode(code string) string {
    if len(code)!=16 {return code}
    return strings.Join([]string{code[:4],code[4:8],code[8:12],code[12:]},"-")
}
func (m *smtpVerificationMailer) SendCode(to,code string) error {
    if !validMailbox(to) {return ErrInvalid}
    conn,err:=tls.DialWithDialer(&net.Dialer{Timeout:10*time.Second},"tcp",m.addr,&tls.Config{ServerName:m.host,MinVersion:tls.VersionTLS12})
    if err!=nil{return err};defer conn.Close()
    if err=conn.SetDeadline(time.Now().Add(15*time.Second));err!=nil{return err}
    c,err:=smtp.NewClient(conn,m.host);if err!=nil{return err};defer c.Close()
    if err=c.Auth(smtp.PlainAuth("",m.username,m.password,m.host));err!=nil{return err}
    if err=c.Mail(m.from);err!=nil{return err};if err=c.Rcpt(to);err!=nil{return err}
    w,err:=c.Data();if err!=nil{return err}
    _,err=fmt.Fprintf(w,"From: %s\r\nTo: %s\r\nSubject: TrustHandshake verification code\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nYour single-use verification code is %s. Enter it on the invitation page, together with the exact email address that received it. Never forward this code. If you did not expect this invitation, ignore this email.\r\n",m.from,to,groupCode(code))
    if err!=nil{_ = w.Close();return err};if err=w.Close();err!=nil{return err}
    // Once DATA has been accepted, a QUIT failure does not mean delivery failed.
    _=c.Quit();return nil
}
