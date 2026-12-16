package grant

import (
	"crypto/ed25519"
	"testing"
	"time"
)

func TestBuiltinTicketRequiresBothTemporaryKeys(t *testing.T) {
	now := time.Now()
	host, issuer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	login, operator, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	until := now.Add(time.Minute)
	if _, err = NewBuiltinOffer(issuer, "sdp", "demo", nil, until); err == nil {
		t.Fatal("accepted missing host key")
	}
	offer, err := NewBuiltinOffer(issuer, "sdp", "demo", host, until)
	if err != nil || !offer.BuiltinSSH() || !offer.Reusable() || offer.VerifyOpenOffer(now) != nil {
		t.Fatalf("invalid offer: %v", err)
	}
	if _, err = NewAnswer(operator, offer, "sdp"); err == nil {
		t.Fatal("accepted unkeyed answer")
	}
	reply, err := NewLoginAnswer(operator, offer, "answer", login)
	if err != nil {
		t.Fatal(err)
	}
	if err = reply.VerifyAnswer(offer, now); err != nil {
		t.Fatal(err)
	}
	if err = reply.VerifyAnswer(offer, until); err == nil {
		t.Fatal("accepted expired reply")
	}
	for _, change := range []func(*Ticket){
		func(r *Ticket) { r.Claims.Version = currentVersion },
		func(r *Ticket) { r.Claims.SSHLoginKey = host },
		func(r *Ticket) { r.Claims.OneShot = true },
		func(r *Ticket) { r.PairingProof = []byte("old proof") },
	} {
		altered := reply
		change(&altered)
		if altered.VerifyAnswer(offer, now) == nil {
			t.Fatal("accepted altered reply")
		}
	}
	offer.Claims.Version = currentVersion
	if offer.VerifyOpenOffer(now) == nil {
		t.Fatal("downgraded a signed invitation")
	}
	native, err := NewLoginOffer(issuer, "sdp", "demo", nil, until)
	if err != nil || native.BuiltinSSH() {
		t.Fatal("lost native mode")
	}
	nativeReply, err := NewAnswer(operator, native, "sdp")
	if err != nil || nativeReply.VerifyAnswer(native, now) != nil {
		t.Fatalf("lost native authentication: %v", err)
	}
}
