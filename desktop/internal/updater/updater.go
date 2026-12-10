package updater

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultRepo    = "wucongkai/uu-remote-macos-network-fix"
	DefaultAPIBase = "https://api.github.com"
	DefaultWebBase = "https://github.com"
	maxBodyBytes   = 256 * 1024
)

// CheckResult describes the outcome of checking GitHub Releases for a newer version.
type CheckResult struct {
	CurrentVersion string `json:"currentVersion"`
	LatestVersion  string `json:"latestVersion"`
	HasUpdate      bool   `json:"hasUpdate"`
	ReleaseURL     string `json:"releaseUrl"`
	DownloadURL    string `json:"downloadUrl"`
	ReleaseNotes   string `json:"releaseNotes"`
	Checked        bool   `json:"checked"`
	Message        string `json:"message"`
}

// Checker queries GitHub Releases for the latest published desktop version.
type Checker struct {
	Repo    string
	APIBase string
	WebBase string
	GOOS    string
	Client  *http.Client
}

// NewChecker returns a Checker configured for the official repository.
func NewChecker(goos string) *Checker {
	return &Checker{
		Repo:    DefaultRepo,
		APIBase: DefaultAPIBase,
		WebBase: DefaultWebBase,
		GOOS:    goos,
		Client: &http.Client{
			Timeout: 6 * time.Second,
		},
	}
}

type githubRelease struct {
	TagName    string        `json:"tag_name"`
	HTMLURL    string        `json:"html_url"`
	Body       string        `json:"body"`
	Draft      bool          `json:"draft"`
	Prerelease bool          `json:"prerelease"`
	Assets     []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// ReleasesPageURL returns the canonical GitHub Releases URL for this checker.
func (c *Checker) ReleasesPageURL() string {
	webBase := strings.TrimRight(c.WebBase, "/")
	if webBase == "" {
		webBase = DefaultWebBase
	}
	repo := c.Repo
	if repo == "" {
		repo = DefaultRepo
	}
	return fmt.Sprintf("%s/%s/releases", webBase, repo)
}

// Check queries the latest GitHub Release and compares it against currentVersion.
func (c *Checker) Check(ctx context.Context, currentVersion string) (CheckResult, error) {
	current := NormalizeVersion(currentVersion)
	fallbackURL := c.ReleasesPageURL()
	res := CheckResult{
		CurrentVersion: current,
		ReleaseURL:     fallbackURL,
		DownloadURL:    fallbackURL,
	}

	apiBase := strings.TrimRight(c.APIBase, "/")
	if apiBase == "" {
		apiBase = DefaultAPIBase
	}
	repo := c.Repo
	if repo == "" {
		repo = DefaultRepo
	}
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: 6 * time.Second}
	}

	endpoint := fmt.Sprintf("%s/repos/%s/releases/latest", apiBase, repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		res.Message = "检查更新失败"
		return res, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "UU-HDU-Fix/"+strings.TrimPrefix(current, "v"))

	resp, err := client.Do(req)
	if err != nil {
		res.Message = "无法连接 GitHub，请稍后重试"
		return res, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		res.Message = fmt.Sprintf("检查更新失败（HTTP %d）", resp.StatusCode)
		return res, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		res.Message = "读取更新信息失败"
		return res, err
	}

	var rel githubRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		res.Message = "解析更新信息失败"
		return res, err
	}

	res.Checked = true
	if rel.Draft || rel.Prerelease || strings.TrimSpace(rel.TagName) == "" {
		res.LatestVersion = current
		res.Message = fmt.Sprintf("当前已是最新版本（%s）", current)
		return res, nil
	}

	latest := NormalizeVersion(rel.TagName)
	res.LatestVersion = latest
	if IsSafeReleaseURL(rel.HTMLURL) {
		res.ReleaseURL = rel.HTMLURL
	}
	res.DownloadURL = pickPlatformDownloadURL(c.GOOS, rel.Assets, res.ReleaseURL)
	res.ReleaseNotes = summarizeNotes(rel.Body, 240)

	cmp, ok := CompareVersions(current, latest)
	if ok && cmp < 0 {
		res.HasUpdate = true
		res.Message = fmt.Sprintf("发现新版本 %s（当前 %s）", latest, current)
	} else {
		res.HasUpdate = false
		res.Message = fmt.Sprintf("当前已是最新版本（%s）", current)
	}
	return res, nil
}

// NormalizeVersion ensures a non-empty version string has a leading "v".
func NormalizeVersion(v string) string {
	s := strings.TrimSpace(v)
	if s == "" {
		return "v0.0.0"
	}
	if strings.HasPrefix(s, "v") || strings.HasPrefix(s, "V") {
		return "v" + s[1:]
	}
	return "v" + s
}

// CompareVersions compares two dotted numeric versions (e.g. "v0.1.03" vs "0.1.4").
// It returns (-1, true) if a < b, (0, true) if a == b, (1, true) if a > b, or (0, false) if either cannot be parsed.
func CompareVersions(a, b string) (int, bool) {
	pa, okA := parseVersionParts(a)
	pb, okB := parseVersionParts(b)
	if !okA || !okB {
		return 0, false
	}
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		var va, vb int
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va < vb {
			return -1, true
		}
		if va > vb {
			return 1, true
		}
	}
	return 0, true
}

func parseVersionParts(v string) ([]int, bool) {
	s := strings.TrimSpace(v)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		s = s[:idx]
	}
	if s == "" {
		return nil, false
	}
	raw := strings.Split(s, ".")
	parts := make([]int, 0, len(raw))
	for _, seg := range raw {
		if seg == "" {
			return nil, false
		}
		n, err := strconv.Atoi(seg)
		if err != nil || n < 0 {
			return nil, false
		}
		parts = append(parts, n)
	}
	return parts, true
}

// IsSafeReleaseURL restricts browser navigation to official GitHub HTTPS URLs.
func IsSafeReleaseURL(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "github.com" || strings.HasSuffix(host, ".githubusercontent.com")
}

func pickPlatformDownloadURL(goos string, assets []githubAsset, fallback string) string {
	var patterns []string
	switch goos {
	case "darwin":
		patterns = []string{"macos-universal.dmg", "macos-universal.zip", ".dmg"}
	case "windows":
		patterns = []string{"windows-amd64.exe", "windows-amd64.zip", ".exe"}
	default:
		return fallback
	}
	for _, pat := range patterns {
		for _, a := range assets {
			if strings.Contains(strings.ToLower(a.Name), pat) && IsSafeReleaseURL(a.BrowserDownloadURL) {
				return a.BrowserDownloadURL
			}
		}
	}
	return fallback
}

func summarizeNotes(body string, maxRunes int) string {
	clean := strings.TrimSpace(body)
	if clean == "" {
		return ""
	}
	runes := []rune(clean)
	if len(runes) <= maxRunes {
		return clean
	}
	return strings.TrimSpace(string(runes[:maxRunes])) + "..."
}
