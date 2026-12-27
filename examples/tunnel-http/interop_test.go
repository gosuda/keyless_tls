package main_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gosuda/keyless_tls/internal/testutil"
)

const (
	interopKeyID        = "interop-key"
	interopWrongKeyID   = "wrong-key-id"
	interopSignerName   = "relay.internal"
	interopTunnelName   = "localhost"
	interopExpectedBody = "keyless tls tunnel app\n"
)

type interopBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *interopBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *interopBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type interopProc struct {
	out  *interopBuffer
	done chan struct{}
	err  error
}

func interopEnv() []string {
	env := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		switch strings.ToLower(key) {
		case "http_proxy", "https_proxy", "all_proxy":
			continue
		}
		env = append(env, kv)
	}
	return append(env, "NO_PROXY=127.0.0.1,localhost", "no_proxy=127.0.0.1,localhost")
}

func startInteropProc(t *testing.T, path string, args ...string) *interopProc {
	t.Helper()
	out := &interopBuffer{}
	cmd := exec.Command(path, args...)
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.Env = interopEnv()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", path, err)
	}
	proc := &interopProc{out: out, done: make(chan struct{})}
	go func() {
		proc.err = cmd.Wait()
		close(proc.done)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-proc.done
	})
	return proc
}

func waitInteropReady(t *testing.T, proc *interopProc, addr string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		select {
		case <-proc.done:
			t.Fatalf("process exited before listening on %s: %v\n%s", addr, proc.err, proc.out.String())
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("process did not listen on %s within 15s: %v\n%s", addr, err, proc.out.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func freeInteropAddr(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split reserved address %q: %v", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse reserved port %q: %v", portStr, err)
	}
	return addr, port
}

func writeInteropFile(t *testing.T, dir, name string, data []byte, perm os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, perm); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

type interopLeafSpec struct {
	caCertPEM []byte
	caKeyPEM  []byte
	cn        string
	dnsNames  []string
	ips       []net.IP
	usage     x509.ExtKeyUsage
}

func issueInteropCert(t *testing.T, spec interopLeafSpec) (certPEM, keyPEM []byte) {
	t.Helper()

	caBlock, _ := pem.Decode(spec.caCertPEM)
	if caBlock == nil {
		t.Fatal("decode CA certificate PEM")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	keyBlock, _ := pem.Decode(spec.caKeyPEM)
	if keyBlock == nil {
		t.Fatal("decode CA key PEM")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatalf("parse CA key: %v", err)
	}
	caKey, ok := parsedKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("CA key type %T, want *ecdsa.PrivateKey", parsedKey)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	limit := new(big.Int).Lsh(big.NewInt(1), 62)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	serial.Add(serial, big.NewInt(1))

	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: spec.cn},
		DNSNames:              spec.dnsNames,
		IPAddresses:           spec.ips,
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{spec.usage},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, &priv.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf certificate for %s: %v", spec.cn, err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal leaf key for %s: %v", spec.cn, err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func buildInteropBinaries(t *testing.T, goPath, dir string) (signerBin, tunnelBin string) {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repository root: %v", err)
	}
	targets := []struct{ name, pkg string }{
		{"relay-signer", "./cmd/relay-signer"},
		{"tunnel-http", "./examples/tunnel-http"},
	}
	paths := make(map[string]string, len(targets))
	for _, target := range targets {
		out := filepath.Join(dir, target.name)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		cmd := exec.CommandContext(ctx, goPath, "build", "-o", out, target.pkg)
		cmd.Dir = root
		var output bytes.Buffer
		cmd.Stdout = &output
		cmd.Stderr = &output
		err := cmd.Run()
		cancel()
		if err != nil {
			t.Fatalf("build %s: %v\n%s", target.pkg, err, output.String())
		}
		paths[target.name] = out
	}
	return paths["relay-signer"], paths["tunnel-http"]
}

type interopTunnelSpec struct {
	listenAddr     string
	certFile       string
	signerAddr     string
	keyID          string
	clientCertFile string
	clientKeyFile  string
	rootCAFile     string
}

func interopTunnelArgs(spec interopTunnelSpec) []string {
	args := []string{
		"-listen", spec.listenAddr,
		"-cert", spec.certFile,
		"-signer-addr", spec.signerAddr,
		"-signer-name", interopSignerName,
		"-key-id", spec.keyID,
		"-root-ca", spec.rootCAFile,
	}
	if spec.clientCertFile != "" {
		args = append(args, "-client-cert", spec.clientCertFile, "-client-key", spec.clientKeyFile)
	}
	return args
}

func runInteropCurl(curlPath, caFile string, port int) (stdout, stderr string, err error, elapsed time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	args := []string{
		"-q", "--silent", "--show-error", "--fail",
		"--noproxy", "*",
		"--proto", "=https",
		"--tlsv1.3", "--tls-max", "1.3",
		"--http1.1",
		"--cacert", caFile,
		"--resolve", fmt.Sprintf("%s:%d:127.0.0.1", interopTunnelName, port),
		"--max-time", "13",
		"--write-out", "\nHTTP:%{http_code} VERIFY:%{ssl_verify_result} VERSION:%{http_version}\n",
		fmt.Sprintf("https://%s:%d/", interopTunnelName, port),
	}
	cmd := exec.CommandContext(ctx, curlPath, args...)
	cmd.Env = interopEnv()
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	start := time.Now()
	out, err := cmd.Output()
	return string(out), errBuf.String(), err, time.Since(start)
}

func TestInteropExternalTLS13OpenSSLAndCurl(t *testing.T) {
	opensslPath, err := exec.LookPath("openssl")
	if err != nil {
		t.Skipf("openssl not found in PATH: %v", err)
	}
	curlPath, err := exec.LookPath("curl")
	if err != nil {
		t.Skipf("curl not found in PATH: %v", err)
	}
	goPath, err := exec.LookPath("go")
	if err != nil {
		t.Skipf("go not found in PATH: %v", err)
	}

	dir := t.TempDir()

	serverCAPEM, serverCAKeyPEM, err := testutil.GenerateCert("keyless-interop-server-ca", true)
	if err != nil {
		t.Fatalf("create server CA: %v", err)
	}
	clientCAPEM, clientCAKeyPEM, err := testutil.GenerateCert("keyless-interop-client-ca", true)
	if err != nil {
		t.Fatalf("create client CA: %v", err)
	}
	otherCAPEM, otherCAKeyPEM, err := testutil.GenerateCert("keyless-interop-other-ca", true)
	if err != nil {
		t.Fatalf("create other CA: %v", err)
	}

	tunnelLeafPEM, tunnelLeafKeyPEM := issueInteropCert(t, interopLeafSpec{
		caCertPEM: serverCAPEM, caKeyPEM: serverCAKeyPEM,
		cn: interopTunnelName, dnsNames: []string{interopTunnelName},
		ips: []net.IP{net.ParseIP("127.0.0.1")}, usage: x509.ExtKeyUsageServerAuth,
	})
	signerLeafPEM, signerLeafKeyPEM := issueInteropCert(t, interopLeafSpec{
		caCertPEM: serverCAPEM, caKeyPEM: serverCAKeyPEM,
		cn: interopSignerName, dnsNames: []string{interopSignerName},
		usage: x509.ExtKeyUsageServerAuth,
	})
	clientLeafPEM, clientLeafKeyPEM := issueInteropCert(t, interopLeafSpec{
		caCertPEM: clientCAPEM, caKeyPEM: clientCAKeyPEM,
		cn: "tunnel-client.internal", dnsNames: []string{"tunnel-client.internal"},
		usage: x509.ExtKeyUsageClientAuth,
	})
	untrustedLeafPEM, untrustedLeafKeyPEM := issueInteropCert(t, interopLeafSpec{
		caCertPEM: otherCAPEM, caKeyPEM: otherCAKeyPEM,
		cn: "tunnel-client.internal", dnsNames: []string{"tunnel-client.internal"},
		usage: x509.ExtKeyUsageClientAuth,
	})

	serverCAFile := writeInteropFile(t, dir, "server-ca.pem", serverCAPEM, 0o644)
	clientCAFile := writeInteropFile(t, dir, "client-ca.pem", clientCAPEM, 0o644)
	tunnelCertFile := writeInteropFile(t, dir, "tunnel-chain.pem",
		append(bytes.Clone(tunnelLeafPEM), serverCAPEM...), 0o644)
	tunnelLeafKeyFile := writeInteropFile(t, dir, "tunnel-leaf.key", tunnelLeafKeyPEM, 0o600)
	signerCertFile := writeInteropFile(t, dir, "signer-server.crt", signerLeafPEM, 0o644)
	signerKeyFile := writeInteropFile(t, dir, "signer-server.key", signerLeafKeyPEM, 0o600)
	clientCertFile := writeInteropFile(t, dir, "tunnel-client.crt", clientLeafPEM, 0o644)
	clientKeyFile := writeInteropFile(t, dir, "tunnel-client.key", clientLeafKeyPEM, 0o600)
	untrustedCertFile := writeInteropFile(t, dir, "untrusted-client.crt", untrustedLeafPEM, 0o644)
	untrustedKeyFile := writeInteropFile(t, dir, "untrusted-client.key", untrustedLeafKeyPEM, 0o600)

	signerBin, tunnelBin := buildInteropBinaries(t, goPath, dir)

	signerAddr, _ := freeInteropAddr(t)
	signer := startInteropProc(t, signerBin,
		"-listen", signerAddr,
		"-key-id", interopKeyID,
		"-tls-cert", signerCertFile,
		"-tls-key", signerKeyFile,
		"-client-ca", clientCAFile,
		"-sign-key", tunnelLeafKeyFile,
	)
	waitInteropReady(t, signer, signerAddr)

	tunnelAddr, tunnelPort := freeInteropAddr(t)
	tunnel := startInteropProc(t, tunnelBin, interopTunnelArgs(interopTunnelSpec{
		listenAddr: tunnelAddr, certFile: tunnelCertFile, signerAddr: signerAddr,
		keyID: interopKeyID, clientCertFile: clientCertFile, clientKeyFile: clientKeyFile,
		rootCAFile: serverCAFile,
	})...)
	waitInteropReady(t, tunnel, tunnelAddr)

	t.Run("OpenSSLHandshake", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, opensslPath,
			"s_client",
			"-connect", tunnelAddr,
			"-servername", interopTunnelName,
			"-verify_hostname", interopTunnelName,
			"-CAfile", serverCAFile,
			"-tls1_3",
			"-ciphersuites", "TLS_AES_128_GCM_SHA256",
			"-groups", "X25519",
			"-sigalgs", "ecdsa_secp256r1_sha256",
			"-alpn", "http/1.1",
			"-verify_return_error",
		)
		cmd.Env = interopEnv()
		cmd.Stdin = strings.NewReader("")
		out, err := cmd.CombinedOutput()
		text := string(out)
		if err != nil {
			t.Fatalf("openssl s_client failed: %v\n%s", err, text)
		}
		for _, want := range []string{
			interopTunnelName,
			"keyless-interop-server-ca",
			"TLSv1.3",
			"TLS_AES_128_GCM_SHA256",
			"ALPN protocol: http/1.1",
			"Verify return code: 0 (ok)",
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("openssl s_client output missing %q:\n%s", want, text)
			}
		}
	})

	t.Run("CurlHTTPSResponse", func(t *testing.T) {
		stdout, stderr, err, _ := runInteropCurl(curlPath, serverCAFile, tunnelPort)
		if err != nil {
			t.Fatalf("curl failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if want := interopExpectedBody + "\nHTTP:200 VERIFY:0 VERSION:1.1\n"; stdout != want {
			t.Fatalf("unexpected response and TLS status: got %q; want %q", stdout, want)
		}
	})

	stallLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve stalled signer address: %v", err)
	}
	t.Cleanup(func() {
		_ = stallLn.Close()
	})
	go func() {
		for {
			conn, err := stallLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	stallAddr := stallLn.Addr().String()

	unavailableAddr, _ := freeInteropAddr(t)
	failures := []struct {
		name       string
		signerAddr string
		keyID      string
		clientCert string
		clientKey  string
	}{
		{"MissingSignerClientCertificate", signerAddr, interopKeyID, "", ""},
		{"UntrustedSignerClientCertificate", signerAddr, interopKeyID, untrustedCertFile, untrustedKeyFile},
		{"WrongKeyID", signerAddr, interopWrongKeyID, clientCertFile, clientKeyFile},
		{"UnavailableSigner", unavailableAddr, interopKeyID, clientCertFile, clientKeyFile},
		{"StalledSigner", stallAddr, interopKeyID, clientCertFile, clientKeyFile},
	}
	for _, tc := range failures {
		t.Run("Failure"+tc.name, func(t *testing.T) {
			addr, port := freeInteropAddr(t)
			proc := startInteropProc(t, tunnelBin, interopTunnelArgs(interopTunnelSpec{
				listenAddr: addr, certFile: tunnelCertFile, signerAddr: tc.signerAddr,
				keyID: tc.keyID, clientCertFile: tc.clientCert, clientKeyFile: tc.clientKey,
				rootCAFile: serverCAFile,
			})...)
			waitInteropReady(t, proc, addr)

			stdout, stderr, err, elapsed := runInteropCurl(curlPath, serverCAFile, port)
			if err == nil {
				t.Fatalf("curl unexpectedly succeeded:\n%s", stdout)
			}
			if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() == 28 || exit.ExitCode() == 7 {
				t.Fatalf("did not observe tunnel rejection: %v: %s", err, stderr)
			}
			if strings.Contains(stdout, interopExpectedBody) {
				t.Fatalf("curl returned expected body despite signer failure:\n%s", stdout)
			}
			if elapsed > 12*time.Second {
				t.Fatalf("curl failure took %v, want rejection within 12s (err=%v, stderr=%s)", elapsed, err, stderr)
			}
		})
	}
}
