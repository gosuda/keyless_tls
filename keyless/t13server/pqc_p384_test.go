package t13server_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/gosuda/keyless_tls/keyless/t13server"
	"github.com/gosuda/keyless_tls/relay/signer"
	"github.com/gosuda/keyless_tls/relay/signrpc"
)

func generateSelfSignedCertForSigner(t *testing.T, priv crypto.Signer, dnsName string) []byte {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

type recordingSigner struct {
	inner t13server.TranscriptSigner
	algs  []string
}

func (r *recordingSigner) SignTranscript(ctx context.Context, req *signrpc.TranscriptSignRequest) (*signrpc.TranscriptSignResponse, error) {
	r.algs = append(r.algs, req.Algorithm)
	return r.inner.SignTranscript(ctx, req)
}

func newStaticSignerService(t *testing.T, keyID string, priv crypto.Signer) *signer.Service {
	t.Helper()
	store := signer.NewStaticKeyStore()
	if err := store.Put(keyID, priv); err != nil {
		t.Fatalf("store.Put: %v", err)
	}
	return &signer.Service{Store: store}
}

func runHandshakeRoundTrip(t *testing.T, certPEM []byte, priv crypto.Signer, clientCurves []tls.CurveID) (serverState, clientState tls.ConnectionState, usedAlg string) {
	t.Helper()
	rec := &recordingSigner{
		inner: newStaticSignerService(t, "test-key", priv),
	}
	srv, err := t13server.NewServer(t13server.Config{
		CertPEM:          certPEM,
		KeyID:            "test-key",
		TranscriptSigner: rec,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("append cert PEM")
	}
	clientCfg := &tls.Config{
		ServerName:       "pqc.example.com",
		RootCAs:          roots,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: clientCurves,
	}
	clientConn := tls.Client(clientRaw, clientCfg)
	serverConn := srv.NewConn(serverRaw, []byte("binding"))

	errCh := make(chan error, 2)
	go func() {
		if err := clientConn.Handshake(); err != nil {
			errCh <- err
			return
		}
		if _, err := clientConn.Write([]byte("ping-pqc")); err != nil {
			errCh <- err
			return
		}
		buf := make([]byte, 8)
		if _, err := io.ReadFull(clientConn, buf); err != nil {
			errCh <- err
			return
		}
		if string(buf) != "pong-pqc" {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		errCh <- nil
	}()
	go func() {
		if err := serverConn.HandshakeContext(context.Background()); err != nil {
			errCh <- err
			return
		}
		buf := make([]byte, 8)
		if _, err := io.ReadFull(serverConn, buf); err != nil {
			errCh <- err
			return
		}
		if string(buf) != "ping-pqc" {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		if _, err := serverConn.Write([]byte("pong-pqc")); err != nil {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	for range 2 {
		if err := <-errCh; err != nil {
			t.Fatalf("handshake/roundtrip failed: %v", err)
		}
	}

	serverEKM, err := serverConn.ExportKeyingMaterial("EXPORTER-keyless-pqc", []byte("ctx"), 32)
	if err != nil {
		t.Fatalf("server ExportKeyingMaterial: %v", err)
	}
	clientCS := clientConn.ConnectionState()
	clientEKM, err := clientCS.ExportKeyingMaterial("EXPORTER-keyless-pqc", []byte("ctx"), 32)
	if err != nil {
		t.Fatalf("client ExportKeyingMaterial: %v", err)
	}
	if !bytes.Equal(serverEKM, clientEKM) {
		t.Fatalf("EKM mismatch: server=%x client=%x", serverEKM, clientEKM)
	}
	if len(rec.algs) != 1 {
		t.Fatalf("expected 1 sign request, got %d", len(rec.algs))
	}
	return serverConn.ConnectionState(), clientCS, rec.algs[0]
}

func TestServer_PQCHybridAndClassicalKeyExchange(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 key: %v", err)
	}
	certPEM := generateSelfSignedCertForSigner(t, priv, "pqc.example.com")

	cases := []struct {
		name         string
		clientCurves []tls.CurveID
		wantCurve    tls.CurveID
	}{
		{"DefaultPrefersX25519MLKEM768", nil, tls.X25519MLKEM768},
		{"SecP384r1MLKEM1024", []tls.CurveID{tls.SecP384r1MLKEM1024}, tls.SecP384r1MLKEM1024},
		{"X25519MLKEM768", []tls.CurveID{tls.X25519MLKEM768}, tls.X25519MLKEM768},
		{"SecP256r1MLKEM768", []tls.CurveID{tls.SecP256r1MLKEM768}, tls.SecP256r1MLKEM768},
		{"ClassicalX25519", []tls.CurveID{tls.X25519}, tls.X25519},
		{"ClassicalP384", []tls.CurveID{tls.CurveP384}, tls.CurveP384},
		{"ClassicalP256", []tls.CurveID{tls.CurveP256}, tls.CurveP256},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			serverCS, clientCS, usedAlg := runHandshakeRoundTrip(t, certPEM, priv, tc.clientCurves)
			if serverCS.CurveID != tc.wantCurve {
				t.Fatalf("server CurveID = %v, want %v", serverCS.CurveID, tc.wantCurve)
			}
			if clientCS.CurveID != tc.wantCurve {
				t.Fatalf("client CurveID = %v, want %v", clientCS.CurveID, tc.wantCurve)
			}
			if usedAlg != signrpc.AlgorithmECDSASHA384 {
				t.Fatalf("signing algorithm = %q, want %q", usedAlg, signrpc.AlgorithmECDSASHA384)
			}
		})
	}
}

func TestServer_P384_P521_RSA4096_Certificates(t *testing.T) {
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 key: %v", err)
	}
	p521Key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-521 key: %v", err)
	}
	rsa4096Key, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatalf("generate RSA-4096 key: %v", err)
	}

	cases := []struct {
		name    string
		priv    crypto.Signer
		wantAlg string
	}{
		{"ECDSA-P384", p384Key, signrpc.AlgorithmECDSASHA384},
		{"ECDSA-P521", p521Key, signrpc.AlgorithmECDSASHA512},
		{"RSA-4096", rsa4096Key, signrpc.AlgorithmRSAPSSSHA256},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			certPEM := generateSelfSignedCertForSigner(t, tc.priv, "pqc.example.com")
			serverCS, clientCS, usedAlg := runHandshakeRoundTrip(t, certPEM, tc.priv, nil)
			if usedAlg != tc.wantAlg {
				t.Fatalf("signing algorithm = %q, want %q", usedAlg, tc.wantAlg)
			}
			if serverCS.CurveID != tls.X25519MLKEM768 || clientCS.CurveID != tls.X25519MLKEM768 {
				t.Fatalf("unexpected negotiated curve: server=%v client=%v", serverCS.CurveID, clientCS.CurveID)
			}
		})
	}
}

func buildRawClientHelloRecord(sigSchemes []uint16, shares []struct {
	group uint16
	data  []byte
}) []byte {
	var exts []byte
	// supported_versions: TLS 1.3
	exts = append(exts, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04)
	// signature_algorithms
	var sa []byte
	for _, s := range sigSchemes {
		sa = binary.BigEndian.AppendUint16(sa, s)
	}
	exts = binary.BigEndian.AppendUint16(exts, 0x000d)
	exts = binary.BigEndian.AppendUint16(exts, uint16(2+len(sa)))
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(sa)))
	exts = append(exts, sa...)
	// key_share
	var ks []byte
	for _, sh := range shares {
		ks = binary.BigEndian.AppendUint16(ks, sh.group)
		ks = binary.BigEndian.AppendUint16(ks, uint16(len(sh.data)))
		ks = append(ks, sh.data...)
	}
	exts = binary.BigEndian.AppendUint16(exts, 0x0033)
	exts = binary.BigEndian.AppendUint16(exts, uint16(2+len(ks)))
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(ks)))
	exts = append(exts, ks...)

	var body []byte
	body = append(body, 0x03, 0x03)             // legacy_version
	body = append(body, make([]byte, 32)...)    // random
	body = append(body, 0x00)                   // session_id len
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher_suites: TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00)             // compression_methods
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	msg := make([]byte, 4+len(body))
	msg[0] = 0x01 // ClientHello
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)

	record := make([]byte, 5+len(msg))
	record[0] = 0x16
	record[1] = 0x03
	record[2] = 0x01
	binary.BigEndian.PutUint16(record[3:5], uint16(len(msg)))
	copy(record[5:], msg)
	return record
}

func TestServer_RejectsDuplicateAndMalformedKeySharesBeforeSigning(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 key: %v", err)
	}
	certPEM := generateSelfSignedCertForSigner(t, priv, "pqc.example.com")

	// Malformed ML-KEM-768 encapsulation key: all 0xFF fails FIPS 203 modulus validation (coeff >= q).
	badHybridShare := bytes.Repeat([]byte{0xff}, mlkem.EncapsulationKeySize768+32)

	cases := []struct {
		name   string
		record []byte
	}{
		{
			name: "DuplicateX25519KeyShare",
			record: buildRawClientHelloRecord(
				[]uint16{t13server.SignatureSchemeECDSAP384SHA384},
				[]struct {
					group uint16
					data  []byte
				}{
					{uint16(tls.X25519), bytes.Repeat([]byte{0x42}, 32)},
					{uint16(tls.X25519), bytes.Repeat([]byte{0x43}, 32)},
				},
			),
		},
		{
			name: "MalformedMLKEM768KeyShare",
			record: buildRawClientHelloRecord(
				[]uint16{t13server.SignatureSchemeECDSAP384SHA384},
				[]struct {
					group uint16
					data  []byte
				}{
					{uint16(tls.X25519MLKEM768), badHybridShare},
				},
			),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recordingSigner{inner: newStaticSignerService(t, "test-key", priv)}
			srv, err := t13server.NewServer(t13server.Config{
				CertPEM:          certPEM,
				KeyID:            "test-key",
				TranscriptSigner: rec,
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}

			clientRaw, serverRaw := net.Pipe()
			defer clientRaw.Close()
			defer serverRaw.Close()

			go func() {
				_, _ = clientRaw.Write(tc.record)
				_ = clientRaw.Close()
			}()

			if err := srv.NewConn(serverRaw, nil).HandshakeContext(context.Background()); err == nil {
				t.Fatalf("%s: expected handshake failure, got nil", tc.name)
			}
			if len(rec.algs) != 0 {
				t.Fatalf("%s: signer was called %d times before rejecting bad ClientHello", tc.name, len(rec.algs))
			}
		})
	}
}

func TestServer_RSAFallsBackToSHA384WhenClientOmitsSHA256(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	certPEM := generateSelfSignedCertForSigner(t, rsaKey, "pqc.example.com")
	rec := &recordingSigner{inner: newStaticSignerService(t, "test-key", rsaKey)}
	srv, err := t13server.NewServer(t13server.Config{
		CertPEM:          certPEM,
		KeyID:            "test-key",
		TranscriptSigner: rec,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// ClientHello offering only RSA-PSS-SHA384 (0x0805) and a valid X25519 share.
	validX25519 := make([]byte, 32)
	validX25519[0] = 9 // Curve25519 basepoint u=9
	record := buildRawClientHelloRecord(
		[]uint16{t13server.SignatureSchemeRSAPSSSHA384},
		[]struct {
			group uint16
			data  []byte
		}{
			{uint16(tls.X25519), validX25519},
		},
	)

	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()

	// Drain ServerHello + encrypted flight so server reaches remote signing, then close.
	go func() {
		_, _ = clientRaw.Write(record)
		buf := make([]byte, 16384)
		_, _ = clientRaw.Read(buf)
		_ = clientRaw.Close()
	}()

	_ = srv.NewConn(serverRaw, nil).HandshakeContext(context.Background())
	if len(rec.algs) != 1 || rec.algs[0] != signrpc.AlgorithmRSAPSSSHA384 {
		t.Fatalf("recorded signer algorithms = %v, want [%s]", rec.algs, signrpc.AlgorithmRSAPSSSHA384)
	}
}
