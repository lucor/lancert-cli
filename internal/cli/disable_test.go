package cli

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	// disableIP is the IPv4 target used in disable command tests.
	disableIP = "192.168.1.50"
	// disableHostname is the registered hostname of the test target.
	disableHostname = "quiet-otter.lancert.dev"
	// disableUser is the test registration's fake API username.
	disableUser = "12345678-1234-4234-9234-123456789abc"
)

// TestDisableArguments checks argument count, target validation, and missing state.
func TestDisableArguments(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("disable unexpectedly contacted the API")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{
			name: "no target",
			want: "expected one private IP address",
		},
		{
			name: "extra target",
			args: []string{disableIP, "fd12::25"},
			want: "expected one private IP address",
		},
		{
			name: "public address",
			args: []string{"8.8.8.8"},
			want: "not a supported private IP address",
		},
		{
			name: "hostname",
			args: []string{disableHostname},
			want: "not a supported private IP address",
		},
		{
			name: "missing IPv4 registration",
			args: []string{disableIP},
			want: "no local registration for " + disableIP,
		},
		{
			name: "missing IPv6 registration",
			args: []string{"FD12:0:0:0:0:0:0:25"},
			want: "no local registration for fd12::25",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			output, err := runDisableCLI(dir, "", append([]string{"--api-url", server.URL, "disable", "--yes"}, tt.args...)...)
			if err == nil || !strings.Contains(err.Error(), tt.want) || output != "" {
				t.Fatalf("disable output = %q, error = %v, want %q", output, err, tt.want)
			}
			store := createStore(t, dir)
			registrations, err := store.Registrations()
			if err != nil || len(registrations) != 0 {
				t.Fatalf("found %d registrations, error = %v", len(registrations), err)
			}
		})
	}
}

// TestDisableConfirmation exercises the prompt, bypass flag, and supported filenames.
func TestDisableConfirmation(t *testing.T) {
	for _, tt := range []struct {
		name, target, ip, input string
		yes, legacy, disable    bool
	}{
		{
			name:    "accepted with legacy-only IPv4 registration",
			ip:      disableIP,
			target:  disableIP,
			input:   "yes\n",
			legacy:  true,
			disable: true,
		},
		{
			name:    "accepted with expanded IPv6 argument",
			ip:      "fd12::25",
			target:  "FD12:0:0:0:0:0:0:25",
			input:   "y\n",
			disable: true,
		},
		{
			name:    "non-interactive",
			ip:      disableIP,
			target:  disableIP,
			yes:     true,
			disable: true,
		},
		{
			name:   "declined",
			ip:     disableIP,
			target: disableIP,
			input:  "no\n",
		},
		{
			name:   "default on empty line",
			ip:     disableIP,
			target: disableIP,
			input:  "\n",
		},
		{
			name:   "unanswered at EOF",
			ip:     disableIP,
			target: disableIP,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("X-Lancert-API-Version", "2")
				io.WriteString(w, `{"status":"disabled"}`)
			}))
			defer server.Close()
			dir := t.TempDir()
			store := createStore(t, dir)
			registration := reg(time.Now(), tt.ip, disableHostname, disableUser)
			registration.APIURL = server.URL
			registration.ACMEDirectory = server.URL + "/acme"
			if err := store.SaveRegistration(registration); err != nil {
				t.Fatal(err)
			}
			if tt.legacy {
				current := filepath.Join(dir, "registrations", "192_168_1_50.json")
				legacy := filepath.Join(dir, "registrations", "192.168.1.50.json")
				if err := os.Rename(current, legacy); err != nil {
					t.Fatal(err)
				}
			}

			args := []string{"disable"}
			if tt.yes {
				args = append(args, "--yes")
			}
			output, err := runDisableCLI(dir, tt.input, append(args, tt.target)...)
			const prompt = "Hostname: " + disableHostname + "\nThis action cannot be undone.\nDisable this registration? [y/N]"
			if strings.Contains(output, prompt) == tt.yes {
				t.Fatalf("unexpected prompt output %q", output)
			}
			if tt.disable {
				if err != nil || !strings.Contains(output, "Registration disabled") || requests.Load() != 1 {
					t.Fatalf("disable output = %q, error = %v, requests = %d", output, err, requests.Load())
				}
			} else if err == nil || !strings.Contains(err.Error(), "not confirmed") || requests.Load() != 0 {
				t.Fatalf("unconfirmed disable output = %q, error = %v, requests = %d", output, err, requests.Load())
			}
			if _, found, err := store.LoadRegistration(tt.ip); err != nil || found == tt.disable {
				t.Fatalf("registration found = %v, error = %v", found, err)
			}
			entries, err := os.ReadDir(filepath.Join(dir, "accounts"))
			if err != nil || len(entries) != 0 {
				t.Fatalf("account directory contains %d files, error = %v", len(entries), err)
			}
		})
	}
}

// TestDisableAPIFailuresKeepRegistration checks that only a validated response permits cleanup.
func TestDisableAPIFailuresKeepRegistration(t *testing.T) {
	for _, tt := range []struct {
		name, version, body, want string
		status                    int
	}{
		{
			name:   "endpoint unavailable",
			status: http.StatusNotFound,
			want:   "unsupported Lancert API version missing",
		},
		{
			name:    "HTTP failure with a success body",
			version: "2",
			status:  http.StatusServiceUnavailable,
			body:    `{"status":"disabled"}`,
			want:    "Service Unavailable",
		},
		{
			name:    "unsupported version",
			version: "1",
			status:  http.StatusOK,
			body:    `{"status":"disabled"}`,
			want:    "unsupported Lancert API version",
		},
		{
			name:    "invalid JSON",
			version: "2",
			status:  http.StatusOK,
			body:    `{`,
			want:    "decode disable response",
		},
		{
			name:    "unknown field",
			version: "2",
			status:  http.StatusOK,
			body:    `{"status":"disabled","extra":true}`,
			want:    "unknown field",
		},
		{
			name:    "trailing JSON",
			version: "2",
			status:  http.StatusOK,
			body:    `{"status":"disabled"} {}`,
			want:    "trailing data",
		},
		{
			name:    "unexpected status",
			version: "2",
			status:  http.StatusOK,
			body:    `{"status":"active"}`,
			want:    "did not confirm",
		},
		{
			name:    "missing status",
			version: "2",
			status:  http.StatusOK,
			body:    `{}`,
			want:    "did not confirm",
		},
		{
			name:    "redirect",
			version: "2",
			status:  http.StatusTemporaryRedirect,
			want:    "Temporary Redirect",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/disable" {
					t.Error("disable followed a redirect")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("X-Lancert-API-Version", tt.version)
				w.Header().Set("Location", "/redirect")
				w.WriteHeader(tt.status)
				io.WriteString(w, tt.body)
			}))
			defer server.Close()
			dir := t.TempDir()
			store := createStore(t, dir)
			registration := reg(time.Now(), disableIP, disableHostname, disableUser)
			registration.APIURL = server.URL
			if err := store.SaveRegistration(registration); err != nil {
				t.Fatal(err)
			}
			current := filepath.Join(dir, "registrations", "192_168_1_50.json")
			legacy := filepath.Join(dir, "registrations", "192.168.1.50.json")
			original := readDisableFile(t, current)
			if err := os.WriteFile(legacy, original, 0o600); err != nil {
				t.Fatal(err)
			}
			output, err := runDisableCLI(dir, "", "disable", "--yes", disableIP)
			if err == nil || !strings.Contains(err.Error(), tt.want) || output != "" {
				t.Fatalf("disable output = %q, error = %v, want %q", output, err, tt.want)
			}
			for _, path := range []string{current, legacy} {
				if !bytes.Equal(readDisableFile(t, path), original) {
					t.Fatalf("registration file changed: %s", path)
				}
			}
		})
	}
}

// TestDisableLifecycle verifies a cleanup retry, preserved state, and re-registration through the CLI.
func TestDisableLifecycle(t *testing.T) {
	dir := t.TempDir()
	store := createStore(t, dir)
	now := time.Now().UTC()
	registration := reg(now, disableIP, disableHostname, disableUser)
	replacement := reg(now, disableIP, "new-otter.lancert.dev", "12345678-1234-4234-9234-123456789abd")
	var disables, registers, acmeCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Lancert-API-Version", "2")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/disable":
			disables.Add(1)
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || r.UserAgent() != "lancert-cli/"+Version {
				t.Error("unexpected disable method, content type or user agent")
			}
			if r.Header.Get("X-Api-User") != registration.Credentials.Username || r.Header.Get("X-Api-Key") != registration.Credentials.Password {
				t.Error("disable did not send the saved registration credentials")
			}
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != `{"subdomain":"quiet-otter"}` {
				t.Error("disable did not send the expected subdomain payload")
			}
			io.WriteString(w, `{"status":"disabled"}`)
		case "/register/" + disableIP:
			registers.Add(1)
			w.WriteHeader(http.StatusCreated)
			if err := json.NewEncoder(w).Encode(replacement.Credentials); err != nil {
				t.Error("could not write replacement registration")
			}
		case "/acme":
			acmeCalls.Add(1)
			http.NotFound(w, r)
		default:
			t.Errorf("unexpected request to %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	override := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("disable contacted the command-line API URL")
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer override.Close()
	registration.APIURL = server.URL
	registration.ACMEDirectory = server.URL + "/acme"
	if err := store.SaveRegistration(registration); err != nil {
		t.Fatal(err)
	}
	// The expired certificate would trigger renewal if either saved registration survived cleanup.
	chain, key := testCert(t, now.Add(-48*time.Hour), now.Add(-24*time.Hour), disableHostname)
	if err := store.SaveCertificate(disableHostname, chain, key); err != nil {
		t.Fatal(err)
	}
	chain, key = testCert(t, now.Add(-72*time.Hour), now.Add(-48*time.Hour), disableHostname)
	if err := store.SaveCertificate(disableHostname, chain, key); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.AccountKey(registration.ACMEDirectory); err != nil {
		t.Fatal(err)
	}
	if err := store.AcceptTerms(registration.ACMEDirectory); err != nil {
		t.Fatal(err)
	}
	other := reg(now, "10.0.0.12", "blue-fox.lancert.dev", disableUser)
	other.ACMEDirectory = registration.ACMEDirectory
	chain, key = testCert(t, now.Add(-time.Hour), now.Add(48*time.Hour), other.Credentials.Hostname)
	block, _ := pem.Decode(chain)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(leaf.Raw)
	other.Renewal.CertificateID = hex.EncodeToString(digest[:])
	other.Renewal.RenewAt = now.Add(time.Hour)
	other.Renewal.NextCheck = now.Add(time.Hour)
	if err := store.SaveRegistration(other); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveCertificate(other.Credentials.Hostname, chain, key); err != nil {
		t.Fatal(err)
	}
	originalFiles := make(map[string][]byte)
	for _, child := range []string{"certs", "accounts"} {
		err := filepath.WalkDir(filepath.Join(dir, child), func(path string, entry fs.DirEntry, err error) error {
			if err == nil && !entry.IsDir() {
				originalFiles[path] = readDisableFile(t, path)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	otherPath := filepath.Join(dir, "registrations", "10_0_0_12.json")
	originalFiles[otherPath] = readDisableFile(t, otherPath)
	current := filepath.Join(dir, "registrations", "192_168_1_50.json")
	legacy := filepath.Join(dir, "registrations", "192.168.1.50.json")
	original := readDisableFile(t, current)
	if err := os.Mkdir(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	disableArgs := []string{
		"--api-url", override.URL, "--ca-cert", filepath.Join(dir, "missing-ca.pem"),
		"--dns-server", "invalid-dns-address", "disable", "--yes", disableIP,
	}
	output, err := runDisableCLI(dir, "", disableArgs...)
	if err == nil || !strings.Contains(err.Error(), "has been disabled, but local cleanup failed") || output != "" {
		t.Fatalf("disable output = %q, error = %v", output, err)
	}
	if !bytes.Equal(readDisableFile(t, current), original) {
		t.Fatal("current registration changed after failed legacy cleanup")
	}
	if err := os.Remove(legacy); err != nil {
		t.Fatal(err)
	}
	stale := reg(now, disableIP, "stale-otter.lancert.dev", disableUser)
	stale.APIURL = override.URL
	legacyData, err := json.Marshal(stale)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, legacyData, 0o600); err != nil {
		t.Fatal(err)
	}
	output, err = runDisableCLI(dir, "", disableArgs...)
	if err != nil || !strings.Contains(output, "Registration disabled") || disables.Load() != 2 {
		t.Fatalf("retry output = %q, error = %v, disables = %d", output, err, disables.Load())
	}
	for _, path := range []string{current, legacy} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected registration file %s to be removed, got %v", path, err)
		}
	}
	output, err = runDisableCLI(dir, "", "list")
	if err != nil || strings.Contains(output, disableHostname) || !strings.Contains(output, other.Credentials.Hostname) {
		t.Fatalf("list output = %q, error = %v", output, err)
	}
	if output, err = runDisableCLI(dir, "", "renew"); err != nil || acmeCalls.Load() != 0 || registers.Load() != 0 {
		t.Fatalf("renew output = %q, error = %v, ACME calls = %d, register calls = %d", output, err, acmeCalls.Load(), registers.Load())
	}
	_, err = runDisableCLI(dir, "", "--api-url", server.URL, "--acme-directory", registration.ACMEDirectory, disableIP)
	if err == nil || !strings.Contains(err.Error(), "register or load ACME account") || registers.Load() != 1 || acmeCalls.Load() == 0 {
		t.Fatalf("re-registration error = %v, register calls = %d, ACME calls = %d", err, registers.Load(), acmeCalls.Load())
	}
	saved, found, err := store.LoadRegistration(disableIP)
	if err != nil || !found || saved.Credentials.Hostname != replacement.Credentials.Hostname {
		t.Fatalf("replacement hostname = %q, found = %v, error = %v", saved.Credentials.Hostname, found, err)
	}
	for path, data := range originalFiles {
		if !bytes.Equal(readDisableFile(t, path), data) {
			t.Errorf("preserved file changed: %s", path)
		}
	}
}

// runDisableCLI invokes the real command dispatcher with isolated local state.
func runDisableCLI(dir, input string, args ...string) (string, error) {
	var output bytes.Buffer
	argv := append([]string{"lancert", "--config-dir", dir}, args...)
	err := Run(argv, strings.NewReader(input), &output, &output)
	return output.String(), err
}

// readDisableFile reads a fixture file for byte-for-byte comparisons.
func readDisableFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
