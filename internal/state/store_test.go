package state

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"go.lucor.dev/lancert-cli/internal/lancertapi"
)

func TestRegistrationAndAccountPersistence(t *testing.T) {
	t.Parallel()
	root := filepath.Join(t.TempDir(), "lancert")
	store, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	registration := Registration{
		TargetIP: "192.168.1.50", APIURL: "https://lancert.dev",
		ACMEDirectory: "https://acme.example/directory", CreatedAt: time.Now().UTC(),
		Credentials: lancertapi.Registration{Hostname: "quiet-otter.lancert.dev", Username: "12345678-1234-4234-9234-123456789abc", Password: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN", Subdomain: "quiet-otter", FullDomain: "_acme-challenge.quiet-otter.lancert.dev"},
	}
	if err := store.SaveRegistration(registration); err != nil {
		t.Fatal(err)
	}
	loaded, found, err := store.LoadRegistration(registration.TargetIP)
	if err != nil || !found || loaded.Credentials.Password != "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN" {
		t.Fatalf("LoadRegistration() = %#v, %v, %v", loaded, found, err)
	}
	key, created, err := store.AccountKey(registration.ACMEDirectory)
	if err != nil || !created || key == nil {
		t.Fatalf("AccountKey() = %v, %v, %v", key, created, err)
	}
	keyAgain, created, err := store.AccountKey(registration.ACMEDirectory)
	if err != nil || created || !keyAgain.PublicKey.Equal(&key.PublicKey) {
		t.Fatalf("second AccountKey() did not reuse key")
	}
	accepted, err := store.TermsAccepted(registration.ACMEDirectory)
	if err != nil || accepted {
		t.Fatalf("TermsAccepted() = %v, %v", accepted, err)
	}
	if err := store.AcceptTerms(registration.ACMEDirectory); err != nil {
		t.Fatal(err)
	}
	accepted, err = store.TermsAccepted(registration.ACMEDirectory)
	if err != nil || !accepted {
		t.Fatalf("TermsAccepted() after acceptance = %v, %v", accepted, err)
	}
	for _, path := range []string{root, filepath.Join(root, "registrations"), filepath.Join(root, "accounts")} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		assertPermissionMode(t, path, info, 0o700)
	}
	path := store.registrationPath(registration.TargetIP)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	assertPermissionMode(t, path, info, 0o600)
}

func assertPermissionMode(t *testing.T, path string, info os.FileInfo, want os.FileMode) {
	t.Helper()
	// Windows does not expose NTFS ACLs through FileMode permissions.
	if runtime.GOOS == "windows" {
		return
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("path %s mode = %v, want %v", path, got, want)
	}
}

func TestRegistrationFilenamesArePortableAndLegacyFilesLoad(t *testing.T) {
	t.Parallel()
	root := filepath.Join(t.TempDir(), "lancert")
	store, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	for targetIP, wantFilename := range map[string]string{
		"192.168.1.50":         "192_168_1_50.json",
		"fd12:3456:789a:1::25": "fd12_3456_789a_1__25.json",
	} {
		registration := testRegistration(targetIP)
		if err := store.SaveRegistration(registration); err != nil {
			t.Fatal(err)
		}
		if got := filepath.Base(store.registrationPath(targetIP)); got != wantFilename {
			t.Fatalf("registration filename = %q, want %q", got, wantFilename)
		}
		if _, err := os.Stat(store.registrationPath(targetIP)); err != nil {
			t.Fatalf("registration file for %s: %v", targetIP, err)
		}
	}

	legacy := testRegistration("192.168.1.51")
	data, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	legacyPath := store.legacyRegistrationPath(legacy.TargetIP)
	if err := os.WriteFile(legacyPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, found, err := store.LoadRegistration(legacy.TargetIP); err != nil || !found {
		t.Fatalf("LoadRegistration() for legacy file = found %v, err %v", found, err)
	}
	registrations, err := store.Registrations()
	if err != nil || len(registrations) != 3 {
		t.Fatalf("Registrations() = %d entries, err %v; want 3", len(registrations), err)
	}
	if err := store.SaveRegistration(legacy); err != nil {
		t.Fatal(err)
	}
	assertNotExists(t, legacyPath)
	if _, err := os.Stat(store.registrationPath(legacy.TargetIP)); err != nil {
		t.Fatalf("migrated registration file: %v", err)
	}
}

func testRegistration(targetIP string) Registration {
	return Registration{
		TargetIP: targetIP, APIURL: "https://lancert.dev",
		ACMEDirectory: "https://acme.example/directory", CreatedAt: time.Now().UTC(),
		Credentials: lancertapi.Registration{Hostname: "quiet-otter.lancert.dev", Username: "12345678-1234-4234-9234-123456789abc", Password: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN", Subdomain: "quiet-otter", FullDomain: "_acme-challenge.quiet-otter.lancert.dev"},
	}
}

func TestSaveCertificateReplacesFilesAndKeepsBackups(t *testing.T) {
	t.Parallel()
	store, err := Open(filepath.Join(t.TempDir(), "lancert"))
	if err != nil {
		t.Fatal(err)
	}
	const hostname = "quiet-otter.lancert.dev"
	if err := store.SaveCertificate(hostname, []byte("chain-one"), []byte("key-one")); err != nil {
		t.Fatal(err)
	}
	chainPath, keyPath := store.CertificatePaths(hostname)
	assertFileContents(t, chainPath, "chain-one")
	assertFileContents(t, keyPath, "key-one")
	assertNotExists(t, chainPath+".bak")
	assertNotExists(t, keyPath+".bak")
	if err := store.SaveCertificate(hostname, []byte("chain-two"), []byte("key-two")); err != nil {
		t.Fatal(err)
	}
	assertFileContents(t, chainPath, "chain-two")
	assertFileContents(t, keyPath, "key-two")
	assertFileContents(t, chainPath+".bak", "chain-one")
	assertFileContents(t, keyPath+".bak", "key-one")
	for _, path := range []string{chainPath, keyPath, chainPath + ".bak", keyPath + ".bak"} {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("file %s mode = %v", path, info.Mode())
		}
		assertPermissionMode(t, path, info, 0o600)
	}
}

func assertFileContents(t *testing.T, path, expected string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil || string(data) != expected {
		t.Fatalf("read %s = %q, %v; want %q", path, data, err, expected)
	}
}

func assertNotExists(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("expected %s not to exist, got %v", path, err)
	}
}
