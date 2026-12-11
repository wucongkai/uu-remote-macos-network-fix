package updater

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultRepo    = "wucongkai/uu-remote-macos-network-fix"
	DefaultAPIBase = "https://api.github.com"
	DefaultWebBase = "https://github.com"

	maxMetadataBytes = 256 * 1024
	maxChecksumBytes = 64 * 1024
	maxAssetBytes    = 100 * 1024 * 1024

	rateLimitMessage = "GitHub 检查更新受限，请稍后重试或手动前往 Releases"
)

var errRateLimited = errors.New("github rate limit exceeded")

// CheckResult describes the outcome of checking GitHub Releases for a newer version.
type CheckResult struct {
	CurrentVersion string `json:"currentVersion"`
	LatestVersion  string `json:"latestVersion"`
	HasUpdate      bool   `json:"hasUpdate"`
	CanAutoInstall bool   `json:"canAutoInstall"`
	AssetName      string `json:"assetName"`
	ReleaseURL     string `json:"releaseUrl"`
	DownloadURL    string `json:"downloadUrl"`
	ChecksumURL    string `json:"checksumUrl"`
	ReleaseNotes   string `json:"releaseNotes"`
	Checked        bool   `json:"checked"`
	Message        string `json:"message"`
}

// Progress reports live in-app update download/verify/install progress to the UI.
type Progress struct {
	Stage      string `json:"stage"`
	Percent    int    `json:"percent"`
	Downloaded int64  `json:"downloaded"`
	Total      int64  `json:"total"`
	Message    string `json:"message"`
}

// Checker queries GitHub Releases and downloads verified platform packages.
type Checker struct {
	Repo                  string
	APIBase               string
	WebBase               string
	GOOS                  string
	Client                *http.Client
	DownloadClient        *http.Client
	allowInsecureTestURLs bool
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
		DownloadClient: &http.Client{
			Timeout: 3 * time.Minute,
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

func (c *Checker) isAllowedURL(raw string) bool {
	if IsSafeReleaseURL(raw) {
		return true
	}
	if c.allowInsecureTestURLs {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return false
		}
		host := strings.ToLower(u.Hostname())
		return host == "127.0.0.1" || host == "::1" || host == "localhost"
	}
	return false
}

func (c *Checker) userAgent(current string) string {
	return "UU-HDU-Fix/" + strings.TrimPrefix(NormalizeVersion(current), "v")
}

func (c *Checker) baseCheckClient() *http.Client {
	if c.Client != nil {
		return c.Client
	}
	return &http.Client{Timeout: 6 * time.Second}
}

func (c *Checker) buildNoRedirectClient(base *http.Client) *http.Client {
	var transport http.RoundTripper
	timeout := 6 * time.Second
	if base != nil {
		transport = base.Transport
		if base.Timeout > 0 {
			timeout = base.Timeout
		}
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func isRateLimitResponse(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return true
	}
	return resp.StatusCode == http.StatusForbidden &&
		strings.TrimSpace(resp.Header.Get("X-RateLimit-Remaining")) == "0"
}

// Check queries the latest GitHub Release and compares it against currentVersion.
// It prefers the GitHub web /releases/latest redirect + SHA256SUMS.txt path to avoid
// the unauthenticated REST API rate limit (60 req/hr per shared exit IP), and falls
// back to the REST API if the web path is unavailable.
func (c *Checker) Check(ctx context.Context, currentVersion string) (CheckResult, error) {
	current := NormalizeVersion(currentVersion)
	webRes, webErr := c.checkViaWeb(ctx, current)
	if webErr == nil {
		return webRes, nil
	}
	if ctx.Err() != nil {
		return webRes, webErr
	}

	apiRes, apiErr := c.checkViaAPI(ctx, current)
	if apiErr == nil {
		return apiRes, nil
	}
	if errors.Is(webErr, errRateLimited) {
		return webRes, webErr
	}
	if errors.Is(apiErr, errRateLimited) {
		return apiRes, apiErr
	}
	return webRes, webErr
}

func (c *Checker) checkViaWeb(ctx context.Context, current string) (CheckResult, error) {
	webBase := strings.TrimRight(c.WebBase, "/")
	if webBase == "" {
		webBase = DefaultWebBase
	}
	repo := strings.Trim(c.Repo, "/")
	if repo == "" {
		repo = DefaultRepo
	}
	fallbackURL := c.ReleasesPageURL()
	res := CheckResult{
		CurrentVersion: current,
		ReleaseURL:     fallbackURL,
		DownloadURL:    fallbackURL,
	}

	endpoint := fmt.Sprintf("%s/%s/releases/latest", webBase, repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		res.Message = "检查更新失败"
		return res, err
	}
	req.Header.Set("User-Agent", c.userAgent(current))

	resp, err := c.buildNoRedirectClient(c.baseCheckClient()).Do(req)
	if err != nil {
		res.Message = "无法连接 GitHub，请稍后重试"
		return res, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if isRateLimitResponse(resp) {
		res.Message = rateLimitMessage
		return res, fmt.Errorf("%w: HTTP %d", errRateLimited, resp.StatusCode)
	}
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		res.Message = fmt.Sprintf("检查更新失败（HTTP %d）", resp.StatusCode)
		return res, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}

	loc := strings.TrimSpace(resp.Header.Get("Location"))
	if loc == "" {
		res.Message = "解析更新信息失败"
		return res, errors.New("missing redirect location")
	}
	targetURL, err := req.URL.Parse(loc)
	if err != nil || !c.isAllowedURL(targetURL.String()) {
		res.Message = "解析更新信息失败"
		return res, fmt.Errorf("untrusted release redirect location: %q", loc)
	}

	rawTag, noReleases, ok := parseLatestReleaseRedirectPath(targetURL.Path, repo)
	if !ok {
		res.Message = "解析更新信息失败"
		return res, fmt.Errorf("unexpected release redirect path: %q", targetURL.Path)
	}
	res.Checked = true
	if noReleases {
		res.LatestVersion = current
		res.Message = fmt.Sprintf("当前已是最新版本（%s）", current)
		return res, nil
	}

	latest := NormalizeVersion(rawTag)
	res.LatestVersion = latest
	res.ReleaseURL = targetURL.String()
	res.DownloadURL = res.ReleaseURL

	cmp, ok := CompareVersions(current, latest)
	if !(ok && cmp < 0) {
		res.HasUpdate = false
		res.Message = fmt.Sprintf("当前已是最新版本（%s）", current)
		return res, nil
	}

	res.HasUpdate = true
	res.Message = fmt.Sprintf("发现新版本 %s（当前 %s）", latest, current)

	checksumURL := fmt.Sprintf("%s/%s/releases/download/%s/SHA256SUMS.txt", webBase, repo, url.PathEscape(rawTag))
	if c.isAllowedURL(checksumURL) {
		safeClient := c.buildSafeClient(c.baseCheckClient(), 6*time.Second)
		if data, err := c.fetchChecksumFile(ctx, safeClient, checksumURL, current); err == nil {
			names := extractSHA256SumAssets(data)
			assets := make([]githubAsset, 0, len(names))
			for _, name := range names {
				assets = append(assets, githubAsset{
					Name:               name,
					BrowserDownloadURL: fmt.Sprintf("%s/%s/releases/download/%s/%s", webBase, repo, url.PathEscape(rawTag), url.PathEscape(name)),
				})
			}
			assetName, assetURL := c.pickAutoInstallAsset(assets)
			if assetName != "" && assetURL != "" {
				res.AssetName = assetName
				res.DownloadURL = assetURL
				res.ChecksumURL = checksumURL
				res.CanAutoInstall = (c.GOOS == "darwin" || c.GOOS == "windows") &&
					c.isAllowedURL(res.DownloadURL) &&
					c.isAllowedURL(res.ChecksumURL)
			}
		}
	}
	return res, nil
}

func parseLatestReleaseRedirectPath(rawPath, repo string) (tag string, noReleases bool, ok bool) {
	p := strings.TrimRight(strings.TrimSpace(rawPath), "/")
	relPrefix := "/" + strings.Trim(repo, "/") + "/releases"
	if strings.EqualFold(p, relPrefix) {
		return "", true, true
	}
	tagPrefix := relPrefix + "/tag/"
	if len(p) <= len(tagPrefix) || !strings.EqualFold(p[:len(tagPrefix)], tagPrefix) {
		return "", false, false
	}
	decoded, err := url.PathUnescape(p[len(tagPrefix):])
	if err != nil {
		return "", false, false
	}
	decoded = strings.TrimSpace(decoded)
	if decoded == "" || decoded == "." || decoded == ".." || strings.ContainsAny(decoded, `/\`) {
		return "", false, false
	}
	return decoded, false, true
}

func (c *Checker) checkViaAPI(ctx context.Context, current string) (CheckResult, error) {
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
	repo := strings.Trim(c.Repo, "/")
	if repo == "" {
		repo = DefaultRepo
	}
	client := c.baseCheckClient()

	endpoint := fmt.Sprintf("%s/repos/%s/releases/latest", apiBase, repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		res.Message = "检查更新失败"
		return res, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", c.userAgent(current))

	resp, err := client.Do(req)
	if err != nil {
		res.Message = "无法连接 GitHub，请稍后重试"
		return res, err
	}
	defer resp.Body.Close()

	if isRateLimitResponse(resp) {
		res.Message = rateLimitMessage
		return res, fmt.Errorf("%w: HTTP %d", errRateLimited, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		res.Message = fmt.Sprintf("检查更新失败（HTTP %d）", resp.StatusCode)
		return res, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes))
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
	if c.isAllowedURL(rel.HTMLURL) {
		res.ReleaseURL = rel.HTMLURL
	}

	assetName, assetURL := c.pickAutoInstallAsset(rel.Assets)
	checksumURL := c.pickChecksumURL(rel.Assets)
	if assetName != "" && assetURL != "" {
		res.AssetName = assetName
		res.DownloadURL = assetURL
	} else {
		res.DownloadURL = res.ReleaseURL
	}
	res.ChecksumURL = checksumURL
	res.CanAutoInstall = (c.GOOS == "darwin" || c.GOOS == "windows") &&
		res.AssetName != "" &&
		c.isAllowedURL(res.DownloadURL) &&
		c.isAllowedURL(res.ChecksumURL)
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

// DownloadAndVerify downloads the platform asset and SHA256SUMS.txt into a temporary directory,
// verifies the SHA256 checksum, and returns the verified asset file path and temp directory.
// On any error, the temporary directory is removed before returning.
func (c *Checker) DownloadAndVerify(ctx context.Context, info CheckResult, onProgress func(Progress)) (filePath, workDir string, err error) {
	if !info.CanAutoInstall || info.AssetName == "" || !c.isAllowedURL(info.DownloadURL) || !c.isAllowedURL(info.ChecksumURL) {
		return "", "", errors.New("当前版本缺少自动更新所需安装包或校验文件，请手动下载")
	}

	report := func(p Progress) {
		if onProgress != nil {
			onProgress(p)
		}
	}

	dlClient := c.buildSafeDownloadClient()

	report(Progress{Stage: "checksum", Percent: 0, Message: "正在获取 SHA256 校验文件..."})
	expectedHash, err := c.fetchExpectedSHA256(ctx, dlClient, info.ChecksumURL, info.AssetName, info.CurrentVersion)
	if err != nil {
		return "", "", fmt.Errorf("获取校验信息失败: %w", err)
	}

	workDir, err = os.MkdirTemp("", "uu-hdu-update-*")
	if err != nil {
		return "", "", fmt.Errorf("创建临时目录失败: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(workDir)
		}
	}()

	safeName := filepath.Base(info.AssetName)
	if safeName == "." || safeName == "/" || safeName == "" {
		return "", "", errors.New("安装包文件名无效")
	}
	filePath = filepath.Join(workDir, safeName)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, info.DownloadURL, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "UU-HDU-Fix/"+strings.TrimPrefix(NormalizeVersion(info.CurrentVersion), "v"))

	resp, err := dlClient.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("下载更新包失败（网络异常或连接超时）: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("下载更新包失败（HTTP %d）", resp.StatusCode)
	}
	if resp.ContentLength > maxAssetBytes {
		return "", "", errors.New("更新包体积异常，已取消下载")
	}

	out, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", "", fmt.Errorf("创建更新临时文件失败: %w", err)
	}

	hasher := sha256.New()
	total := resp.ContentLength
	var downloaded int64
	buf := make([]byte, 32*1024)
	lastPercent := -1
	lastReport := time.Time{}

	report(Progress{Stage: "downloading", Percent: 0, Total: total, Message: fmt.Sprintf("正在下载 %s...", info.LatestVersion)})
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			downloaded += int64(n)
			if downloaded > maxAssetBytes {
				_ = out.Close()
				return "", "", errors.New("更新包体积超出安全上限，已取消")
			}
			if _, werr := out.Write(buf[:n]); werr != nil {
				_ = out.Close()
				return "", "", fmt.Errorf("写入更新文件失败: %w", werr)
			}
			_, _ = hasher.Write(buf[:n])

			pct := 0
			if total > 0 {
				pct = int(downloaded * 100 / total)
				if pct > 100 {
					pct = 100
				}
			}
			now := time.Now()
			if pct != lastPercent && (now.Sub(lastReport) >= 120*time.Millisecond || pct == 100) {
				lastPercent = pct
				lastReport = now
				msg := fmt.Sprintf("正在下载 %s（%d%%）...", info.LatestVersion, pct)
				if total <= 0 {
					msg = fmt.Sprintf("正在下载 %s（%.1f MB）...", info.LatestVersion, float64(downloaded)/(1024*1024))
				}
				report(Progress{
					Stage:      "downloading",
					Percent:    pct,
					Downloaded: downloaded,
					Total:      total,
					Message:    msg,
				})
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = out.Close()
			return "", "", fmt.Errorf("下载更新包中断: %w", rerr)
		}
	}
	if err := out.Close(); err != nil {
		return "", "", err
	}

	report(Progress{Stage: "verifying", Percent: 100, Downloaded: downloaded, Total: total, Message: "正在校验 SHA256 完整性..."})
	actualHash := strings.ToLower(hex.EncodeToString(hasher.Sum(nil)))
	if subtle.ConstantTimeCompare([]byte(actualHash), []byte(expectedHash)) != 1 {
		return "", "", errors.New("SHA256 校验未通过，文件可能损坏或被篡改，已放弃更新")
	}

	cleanup = false
	return filePath, workDir, nil
}

func (c *Checker) buildSafeDownloadClient() *http.Client {
	base := c.DownloadClient
	if base == nil {
		base = c.Client
	}
	return c.buildSafeClient(base, 3*time.Minute)
}

func (c *Checker) buildSafeClient(base *http.Client, defaultTimeout time.Duration) *http.Client {
	var transport http.RoundTripper
	timeout := defaultTimeout
	if base != nil {
		transport = base.Transport
		if base.Timeout > 0 {
			timeout = base.Timeout
		}
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("重定向次数过多")
			}
			if !c.isAllowedURL(req.URL.String()) {
				return fmt.Errorf("拒绝跳转至非官方域名: %s", req.URL.Host)
			}
			return nil
		},
	}
}

func (c *Checker) fetchChecksumFile(ctx context.Context, client *http.Client, checksumURL, currentVersion string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.userAgent(currentVersion))

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxChecksumBytes))
}

func (c *Checker) fetchExpectedSHA256(ctx context.Context, client *http.Client, checksumURL, assetName, currentVersion string) (string, error) {
	data, err := c.fetchChecksumFile(ctx, client, checksumURL, currentVersion)
	if err != nil {
		return "", err
	}
	return ParseSHA256Sums(data, assetName)
}

func extractSHA256SumAssets(data []byte) []string {
	var names []string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		hash := strings.ToLower(fields[0])
		if len(hash) != 64 {
			continue
		}
		if _, err := hex.DecodeString(hash); err != nil {
			continue
		}
		rawName := strings.TrimPrefix(fields[1], "*")
		name := filepath.Base(rawName)
		if name == "" || name == "." || name == ".." || name != rawName || strings.ContainsAny(name, `/\`) {
			continue
		}
		names = append(names, name)
	}
	return names
}

// ParseSHA256Sums extracts the expected 64-character lowercase hex SHA256 digest for assetName.
func ParseSHA256Sums(data []byte, assetName string) (string, error) {
	target := filepath.Base(strings.TrimSpace(assetName))
	if target == "" {
		return "", errors.New("空的目标文件名")
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		hash := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		name = filepath.Base(name)
		if name != target {
			continue
		}
		if len(hash) != 64 {
			return "", errors.New("SHA256 格式无效")
		}
		if _, err := hex.DecodeString(hash); err != nil {
			return "", errors.New("SHA256 编码无效")
		}
		return hash, nil
	}
	return "", fmt.Errorf("SHA256SUMS.txt 中未找到 %s 的校验值", target)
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

// IsSafeReleaseURL restricts network fetches and browser navigation to official GitHub HTTPS URLs.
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

func (c *Checker) pickAutoInstallAsset(assets []githubAsset) (string, string) {
	var patterns []string
	switch c.GOOS {
	case "darwin":
		// macOS in-app replacement unpacks the .zip containing the .app bundle via ditto.
		patterns = []string{"macos-universal.zip"}
	case "windows":
		// Windows in-app replacement swaps the single-file .exe directly.
		patterns = []string{"windows-amd64.exe"}
	default:
		return "", ""
	}
	for _, pat := range patterns {
		for _, a := range assets {
			if strings.Contains(strings.ToLower(a.Name), pat) && c.isAllowedURL(a.BrowserDownloadURL) {
				return a.Name, a.BrowserDownloadURL
			}
		}
	}
	return "", ""
}

func (c *Checker) pickChecksumURL(assets []githubAsset) string {
	for _, a := range assets {
		if strings.EqualFold(strings.TrimSpace(a.Name), "SHA256SUMS.txt") && c.isAllowedURL(a.BrowserDownloadURL) {
			return a.BrowserDownloadURL
		}
	}
	return ""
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
