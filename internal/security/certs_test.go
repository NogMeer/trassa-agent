// SPDX-License-Identifier: AGPL-3.0-only

package security

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/NogMeer/trassa-agent/gen/trassa/agent/v1"
	"github.com/NogMeer/trassa-agent/internal/certrenewal"
)

// CERT_EXPIRING: к находке о сроке — сведения о продлении (cert_renewal), к прошедшей проверке — нет.
func TestCertFindingCarriesRenewal(t *testing.T) {
	now := time.Now()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "box.example", Organization: []string{"Box"}},
		DNSNames: []string{"box.example"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(5 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	port := uint32(ln.Addr().(*net.TCPAddr).Port)
	sys := &System{Root: t.TempDir(), Now: time.Now, CertRenewal: &certrenewal.Env{Root: t.TempDir()}}
	s := newScan(sys)
	s.listeners, s.listenersDone = []*agentv1.Listener{{Protocol: "tcp", Address: "127.0.0.1", Port: port, Public: true, Process: "nginx"}}, true
	out := checkCerts(context.Background(), s, false)
	if len(out) != 1 || out[0].State != agentv1.CheckState_CHECK_STATE_FAIL || !strings.Contains(out[0].Evidence, "(осталось 4 дн.)") {
		t.Fatalf("%+v", out)
	}
	r := out[0].CertRenewal
	if r.GetManager() != agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_MANUAL || r.GetNote() != "самоподписанный сертификат" {
		t.Fatalf("сведения о продлении: %+v", r)
	}
	if out := checkCerts(context.Background(), s, true); len(out) != 1 || out[0].CertRenewal != nil {
		t.Fatalf("прошедшая проверка без сведений: %+v", out)
	}
}
