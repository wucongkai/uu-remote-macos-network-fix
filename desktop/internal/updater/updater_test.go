package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
		ok   bool
	}{
		{"v0.1.03", "v0.1.04", -1, true},
		{"0.1.03", "0.1.4", -1, true},
		{"v0.1.03", "v0.1.3", 0, true},
		{"v0.1.04", "v0.1.03", 1, true},
		{"v0.1.9", "v0.2.0", -1, true},
		{"v0.1", "v0.1.1", -1, true},
		{"v0.1.03-beta.1", "v0.1.03", 0, true},
		{"dev", "v0.1.03", 0, false},
		{"", "v0.1.03", 0, false},
	}
	for _, tc := range cases {
		got, ok := CompareVersions(tc.a, tc.b)
		if ok != tc.ok || got != tc.want {
			t.Errorf("CompareVersions(%q, %q) = (%d, %v), want (%d, %v)", tc.a, tc.b, got, ok, tc.want, tc.ok)
		}
	}
}

func TestIsSafeReleaseURL(t *testing.T) {
	valid := []string{
		"https://github.com/wucongkai/uu-remote-macos-network-fix/releases/tag/v0.1.04",
		"https://objects.githubusercontent.com/some/asset.dmg",
		"https://release-assets.githubusercontent.com/some/asset.exe",
	}
	for _, u := range valid {
		if !IsSafeReleaseURL(u) {
			t.Errorf("expected safe URL: %s", u)
		}
	}

	invalid := []string{
		"",
		"http://github.com/wucongkai/uu-remote-macos-network-fix/releases",
		"javascript:alert(1)",
		"file:///etc/passwd",
		"https://evil-github.com/release",
		"https://example.com/file.exe",
	}
	for _, u := range invalid {
		if IsSafeReleaseURL(u) {
			t.Errorf("expected unsafe URL to be rejected: %s", u)
		}
	}
}

func TestParseSHA256Sums(t *testing.T) {
	sum := strings.Repeat("a", 64)
	sum2 := strings.Repeat("b", 64)
	body := fmt.Sprintf("%s  UU-HDU-Fix-macos-universal.zip\n%s *UU-HDU-Fix-windows-amd64.exe\n", strings.ToUpper(sum), sum2)

	got, err := ParseSHA256Sums([]byte(body), "UU-HDU-Fix-macos-universal.zip")
	if err != nil || got != sum {
		t.Fatalf("unexpected macOS checksum: got=%q err=%v", got, err)
	}
	got2, err := ParseSHA256Sums([]byte(body), "UU-HDU-Fix-windows-amd64.exe")
	if err != nil || got2 != sum2 {
		t.Fatalf("unexpected Windows checksum: got=%q err=%v", got2, err)
	}
	if _, err := ParseSHA256Sums([]byte(body), "missing.zip"); err == nil {
		t.Fatal("expected error for missing asset")
	}
	if _, err := ParseSHA256Sums([]byte("notahash  UU-HDU-Fix-macos-universal.zip\n"), "UU-HDU-Fix-macos-universal.zip"); err == nil {
		t.Fatal("expected error for malformed hash")
	}
}

func TestCheckerDetectsNewReleaseAndPicksAutoInstallAsset(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/wucongkai/uu-remote-macos-network-fix/releases/latest" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(githubRelease{
			TagName: "v0.1.05",
			HTMLURL: "https://github.com/wucongkai/uu-remote-macos-network-fix/releases/tag/v0.1.05",
			Body:    "支持应用内自动更新",
			Assets: []githubAsset{
				{
					Name:               "UU-HDU-Fix-macos-universal.dmg",
					BrowserDownloadURL: "https://github.com/wucongkai/uu-remote-macos-network-fix/releases/download/v0.1.05/UU-HDU-Fix-macos-universal.dmg",
				},
				{
					Name:               "UU-HDU-Fix-macos-universal.zip",
					BrowserDownloadURL: "https://github.com/wucongkai/uu-remote-macos-network-fix/releases/download/v0.1.05/UU-HDU-Fix-macos-universal.zip",
				},
				{
					Name:               "UU-HDU-Fix-windows-amd64.exe",
					BrowserDownloadURL: "https://github.com/wucongkai/uu-remote-macos-network-fix/releases/download/v0.1.05/UU-HDU-Fix-windows-amd64.exe",
				},
				{
					Name:               "SHA256SUMS.txt",
					BrowserDownloadURL: "https://github.com/wucongkai/uu-remote-macos-network-fix/releases/download/v0.1.05/SHA256SUMS.txt",
				},
			},
		})
	}))
	defer srv.Close()

	macChecker := &Checker{
		Repo:    DefaultRepo,
		APIBase: srv.URL,
		WebBase: DefaultWebBase,
		GOOS:    "darwin",
		Client:  srv.Client(),
	}
	res, err := macChecker.Check(context.Background(), "0.1.04")
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if !res.Checked || !res.HasUpdate || !res.CanAutoInstall {
		t.Fatalf("expected HasUpdate=true and CanAutoInstall=true, got %+v", res)
	}
	if res.AssetName != "UU-HDU-Fix-macos-universal.zip" {
		t.Fatalf("expected darwin auto-install asset to be .zip, got %s", res.AssetName)
	}

	winChecker := &Checker{
		Repo:    DefaultRepo,
		APIBase: srv.URL,
		WebBase: DefaultWebBase,
		GOOS:    "windows",
		Client:  srv.Client(),
	}
	winRes, err := winChecker.Check(context.Background(), "0.1.04")
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if !winRes.CanAutoInstall || winRes.AssetName != "UU-HDU-Fix-windows-amd64.exe" {
		t.Fatalf("unexpected windows auto-install result: %+v", winRes)
	}

	sameRes, err := macChecker.Check(context.Background(), "v0.1.05")
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if sameRes.HasUpdate {
		t.Fatalf("expected HasUpdate=false for same version, got %+v", sameRes)
	}
}

func TestDownloadAndVerifySuccessAndMismatch(t *testing.T) {
	payload := []byte("MZ-mock-update-binary-payload-content-0123456789")
	digest := sha256.Sum256(payload)
	validHash := hex.EncodeToString(digest[:])
	serveBadHash := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/SHA256SUMS.txt":
			h := validHash
			if serveBadHash {
				h = strings.Repeat("0", 64)
			}
			_, _ = fmt.Fprintf(w, "%s  UU-HDU-Fix-windows-amd64.exe\n", h)
		case "/UU-HDU-Fix-windows-amd64.exe":
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	checker := &Checker{
		Repo:                  DefaultRepo,
		APIBase:               srv.URL,
		WebBase:               DefaultWebBase,
		GOOS:                  "windows",
		Client:                srv.Client(),
		DownloadClient:        srv.Client(),
		allowInsecureTestURLs: true,
	}
	info := CheckResult{
		CurrentVersion: "v0.1.04",
		LatestVersion:  "v0.1.05",
		HasUpdate:      true,
		CanAutoInstall: true,
		AssetName:      "UU-HDU-Fix-windows-amd64.exe",
		DownloadURL:    srv.URL + "/UU-HDU-Fix-windows-amd64.exe",
		ChecksumURL:    srv.URL + "/SHA256SUMS.txt",
	}

	var stages []string
	filePath, workDir, err := checker.DownloadAndVerify(context.Background(), info, func(p Progress) {
		stages = append(stages, p.Stage)
	})
	if err != nil {
		t.Fatalf("DownloadAndVerify failed: %v", err)
	}
	defer os.RemoveAll(workDir)

	gotBytes, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if string(gotBytes) != string(payload) {
		t.Fatalf("downloaded bytes mismatch")
	}
	if len(stages) < 2 {
		t.Fatalf("expected progress callbacks, got %v", stages)
	}

	// Now force SHA256 mismatch and confirm error + temp dir cleanup.
	serveBadHash = true
	badFile, badDir, err := checker.DownloadAndVerify(context.Background(), info, nil)
	if err == nil {
		_ = os.RemoveAll(badDir)
		t.Fatalf("expected SHA256 mismatch error, got file=%s", badFile)
	}
	if badDir != "" {
		if _, statErr := os.Stat(badDir); !os.IsNotExist(statErr) {
			t.Fatalf("expected temp workDir %s to be cleaned up on checksum failure", badDir)
		}
	}
}

func TestCheckerSanitizesUntrustedURLsAndIgnoresPrerelease(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(githubRelease{
			TagName: "v0.1.05",
			HTMLURL: "https://evil.example/release",
			Assets: []githubAsset{
				{
					Name:               "UU-HDU-Fix-macos-universal.zip",
					BrowserDownloadURL: "https://evil.example/malware.zip",
				},
				{
					Name:               "SHA256SUMS.txt",
					BrowserDownloadURL: "https://evil.example/SHA256SUMS.txt",
				},
			},
		})
	}))
	defer srv.Close()

	checker := &Checker{
		Repo:    DefaultRepo,
		APIBase: srv.URL,
		WebBase: DefaultWebBase,
		GOOS:    "darwin",
		Client:  srv.Client(),
	}
	res, err := checker.Check(context.Background(), "0.1.04")
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	wantFallback := "https://github.com/wucongkai/uu-remote-macos-network-fix/releases"
	if res.ReleaseURL != wantFallback || res.DownloadURL != wantFallback || res.CanAutoInstall {
		t.Fatalf("expected untrusted URLs to disable auto-install and fall back, got %+v", res)
	}

	preSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(githubRelease{
			TagName:    "v0.2.0-rc1",
			Prerelease: true,
		})
	}))
	defer preSrv.Close()

	checker.APIBase = preSrv.URL
	checker.Client = preSrv.Client()
	preRes, err := checker.Check(context.Background(), "0.1.04")
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if preRes.HasUpdate {
		t.Fatalf("expected prerelease to be ignored, got %+v", preRes)
	}
}

func TestCheckerHandlesHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	checker := &Checker{
		Repo:    DefaultRepo,
		APIBase: srv.URL,
		WebBase: DefaultWebBase,
		GOOS:    "darwin",
		Client:  srv.Client(),
	}
	res, err := checker.Check(context.Background(), "0.1.04")
	if err == nil {
		t.Fatal("expected error on HTTP 500")
	}
	if res.HasUpdate || res.Checked {
		t.Fatalf("expected Checked=false and HasUpdate=false on error, got %+v", res)
	}
}
