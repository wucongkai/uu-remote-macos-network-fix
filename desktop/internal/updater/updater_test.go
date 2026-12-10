package updater

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

func TestCheckerDetectsNewReleaseAndPicksPlatformAsset(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/wucongkai/uu-remote-macos-network-fix/releases/latest" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(githubRelease{
			TagName: "v0.1.04",
			HTMLURL: "https://github.com/wucongkai/uu-remote-macos-network-fix/releases/tag/v0.1.04",
			Body:    "修复打开 UU 远程与默认设置",
			Assets: []githubAsset{
				{
					Name:               "UU-HDU-Fix-macos-universal.dmg",
					BrowserDownloadURL: "https://github.com/wucongkai/uu-remote-macos-network-fix/releases/download/v0.1.04/UU-HDU-Fix-macos-universal.dmg",
				},
				{
					Name:               "UU-HDU-Fix-windows-amd64.exe",
					BrowserDownloadURL: "https://github.com/wucongkai/uu-remote-macos-network-fix/releases/download/v0.1.04/UU-HDU-Fix-windows-amd64.exe",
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
	res, err := macChecker.Check(context.Background(), "0.1.03")
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if !res.Checked || !res.HasUpdate {
		t.Fatalf("expected HasUpdate=true, got %+v", res)
	}
	if res.LatestVersion != "v0.1.04" {
		t.Fatalf("expected LatestVersion=v0.1.04, got %s", res.LatestVersion)
	}
	if res.DownloadURL != "https://github.com/wucongkai/uu-remote-macos-network-fix/releases/download/v0.1.04/UU-HDU-Fix-macos-universal.dmg" {
		t.Fatalf("unexpected darwin DownloadURL: %s", res.DownloadURL)
	}

	winChecker := &Checker{
		Repo:    DefaultRepo,
		APIBase: srv.URL,
		WebBase: DefaultWebBase,
		GOOS:    "windows",
		Client:  srv.Client(),
	}
	winRes, err := winChecker.Check(context.Background(), "0.1.03")
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if winRes.DownloadURL != "https://github.com/wucongkai/uu-remote-macos-network-fix/releases/download/v0.1.04/UU-HDU-Fix-windows-amd64.exe" {
		t.Fatalf("unexpected windows DownloadURL: %s", winRes.DownloadURL)
	}

	// Same version should report no update.
	sameRes, err := macChecker.Check(context.Background(), "v0.1.04")
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if sameRes.HasUpdate {
		t.Fatalf("expected HasUpdate=false for same version, got %+v", sameRes)
	}
}

func TestCheckerSanitizesUntrustedURLsAndIgnoresPrerelease(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(githubRelease{
			TagName: "v0.1.05",
			HTMLURL: "https://evil.example/release",
			Assets: []githubAsset{
				{
					Name:               "UU-HDU-Fix-macos-universal.dmg",
					BrowserDownloadURL: "https://evil.example/malware.dmg",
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
	res, err := checker.Check(context.Background(), "0.1.03")
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	wantFallback := "https://github.com/wucongkai/uu-remote-macos-network-fix/releases"
	if res.ReleaseURL != wantFallback || res.DownloadURL != wantFallback {
		t.Fatalf("expected untrusted URLs to fall back to %s, got release=%s download=%s", wantFallback, res.ReleaseURL, res.DownloadURL)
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
	preRes, err := checker.Check(context.Background(), "0.1.03")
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
	res, err := checker.Check(context.Background(), "0.1.03")
	if err == nil {
		t.Fatal("expected error on HTTP 500")
	}
	if res.HasUpdate || res.Checked {
		t.Fatalf("expected Checked=false and HasUpdate=false on error, got %+v", res)
	}
}
