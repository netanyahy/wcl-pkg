// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 zhenya (White Cat Linux)

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	defaultRepoURL    = "https://pkg.ptzcats.ru"
	defaultFallbackIP = "192.168.5.45"
	version           = "0.3.5"
)

var (
	targetRoot        = "/"
	activeFallback    = false
	fallbackHTTPPlain = false
)

func rootPath(abs string) string {
	rel := strings.TrimPrefix(abs, "/")
	if targetRoot == "/" || targetRoot == "" {
		return "/" + rel
	}
	return filepath.Join(targetRoot, rel)
}

func stateDir() string     { return rootPath("/var/lib/wcl-pkg") }
func installedDir() string { return rootPath("/var/lib/wcl-pkg/installed") }
func cacheDir() string     { return rootPath("/var/cache/wcl-pkg") }
func indexFile() string    { return rootPath("/var/lib/wcl-pkg/index.json") }
func configFile() string   { return rootPath("/etc/wcl-pkg.conf") }

// Protected paths that must never be overwritten on White Cat Linux (LFS)
var protectedExact = map[string]bool{
	"etc/passwd":            true,
	"etc/shadow":            true,
	"etc/group":             true,
	"etc/gshadow":           true,
	"etc/fstab":             true,
	"etc/os-release":        true,
	"etc/lsb-release":       true,
	"etc/hostname":          true,
	"etc/hosts":             true,
	"etc/resolv.conf":       true,
	"etc/inittab":           true,
	"etc/wcl-pkg.conf":      true,
	"etc/sudoers":           true,
	"etc/issue":             true,
	"etc/sysconfig/network": true,
	"etc/X11/xinit/xinitrc": true,
}

var protectedPrefixes = []string{
	"boot/",
	"lib/modules/",
	"usr/lib/modules/",
	"install/",
	"var/log/packages/",
	"var/log/scripts/",
}

type RepoIndex struct {
	Repo      string    `json:"repo"`
	Source    string    `json:"source"`
	UpdatedAt string    `json:"updated_at"`
	Count     int       `json:"count"`
	Packages  []Package `json:"packages"`
}

type Package struct {
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	Arch        string   `json:"arch"`
	Category    string   `json:"category"`
	Filename    string   `json:"filename"`
	URL         string   `json:"url"`
	Size        int64    `json:"size"`
	SHA256      string   `json:"sha256"`
	Deps        []string `json:"deps"`
	Description string   `json:"description"`
}

type InstalledRecord struct {
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	Filename    string   `json:"filename"`
	SHA256      string   `json:"sha256"`
	InstalledAt string   `json:"installed_at"`
	Files       []string `json:"files"`
}

func getRepoURL() string {
	if env := os.Getenv("WCL_PKG_REPO"); env != "" {
		return strings.TrimRight(env, "/")
	}
	if b, err := os.ReadFile(configFile()); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(b)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.HasPrefix(line, "repo=") {
				return strings.TrimRight(strings.TrimPrefix(line, "repo="), "/")
			}
		}
	}
	return defaultRepoURL
}

func getFallbackIP() string {
	if env := os.Getenv("WCL_PKG_FALLBACK_IP"); env != "" {
		return strings.TrimSpace(env)
	}
	if b, err := os.ReadFile(configFile()); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(b)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "fallback_ip=") {
				return strings.TrimSpace(strings.TrimPrefix(line, "fallback_ip="))
			}
		}
	}
	return defaultFallbackIP
}

func httpClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: 120 * time.Second}
}

func fallbackHTTPSClient(ip, serverName string) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil || port == "" {
				port = "443"
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
		},
		TLSClientConfig:       &tls.Config{ServerName: serverName},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: 120 * time.Second}
}

func httpGetWithFallback(rawURL string) (*http.Response, error) {
	fbIP := getFallbackIP()
	doPlainHTTP := func() (*http.Response, error) {
		httpURL := strings.Replace(rawURL, "https://", "http://", 1)
		// Replace host with IP and preserve Host header
		rest := strings.TrimPrefix(httpURL, "http://")
		slash := strings.IndexByte(rest, '/')
		host := rest
		path := "/"
		if slash >= 0 {
			host = rest[:slash]
			path = rest[slash:]
		}
		req, err := http.NewRequest("GET", "http://"+fbIP+path, nil)
		if err != nil {
			return nil, err
		}
		req.Host = host
		return httpClient().Do(req)
	}

	if activeFallback && fbIP != "" {
		if fallbackHTTPPlain {
			return doPlainHTTP()
		}
		return fallbackHTTPSClient(fbIP, "pkg.ptzcats.ru").Get(rawURL)
	}

	resp, err := httpClient().Get(rawURL)
	if err == nil && resp.StatusCode < 500 {
		return resp, nil
	}
	if resp != nil {
		resp.Body.Close()
	}

	if fbIP == "" || !strings.Contains(rawURL, "pkg.ptzcats.ru") {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("request to %s failed", rawURL)
	}

	fmt.Fprintf(os.Stderr, "Warning: cannot connect to pkg.ptzcats.ru, falling back to direct IP %s...\n", fbIP)
	if resp2, err2 := fallbackHTTPSClient(fbIP, "pkg.ptzcats.ru").Get(rawURL); err2 == nil && resp2.StatusCode < 500 {
		activeFallback = true
		return resp2, nil
	} else if resp2 != nil {
		resp2.Body.Close()
	}

	if resp3, err3 := doPlainHTTP(); err3 == nil {
		activeFallback = true
		fallbackHTTPPlain = true
		return resp3, nil
	} else {
		if err != nil {
			return nil, fmt.Errorf("domain failed (%v) and fallback IP %s failed (%v)", err, fbIP, err3)
		}
		return nil, err3
	}
}

func ensureDirs() error {
	for _, d := range []string{stateDir(), installedDir(), cacheDir()} {
		if err := os.MkdirAll(d, 0755); err != nil {
			return err
		}
	}
	return nil
}

func cmdSync() error {
	if err := ensureDirs(); err != nil {
		return err
	}
	url := getRepoURL() + "/index.json"
	fmt.Printf("Syncing index from %s...\n", url)
	resp, err := httpGetWithFallback(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	var buf bytes.Buffer
	if err := copyDownload(&buf, resp, resp.ContentLength); err != nil {
		return err
	}
	data := buf.Bytes()
	var idx RepoIndex
	if err := json.Unmarshal(data, &idx); err != nil {
		return fmt.Errorf("invalid index.json: %w", err)
	}
	tmp := indexFile() + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	if err := os.Rename(tmp, indexFile()); err != nil {
		return err
	}
	fmt.Printf("Synced %d packages (updated %s).\n", idx.Count, idx.UpdatedAt)
	return nil
}

func loadIndex() (*RepoIndex, error) {
	data, err := os.ReadFile(indexFile())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if err := cmdSync(); err != nil {
				return nil, err
			}
			data, err = os.ReadFile(indexFile())
			if err != nil {
				return nil, err
			}
		} else {
			return nil, err
		}
	}
	var idx RepoIndex
	if err := json.Unmarshal(data, &idx); err != nil {
		return nil, err
	}
	return &idx, nil
}

func loadInstalled() map[string]InstalledRecord {
	res := make(map[string]InstalledRecord)
	entries, err := os.ReadDir(installedDir())
	if err != nil {
		return res
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(installedDir(), e.Name()))
		if err != nil {
			continue
		}
		var rec InstalledRecord
		if err := json.Unmarshal(b, &rec); err == nil && rec.Name != "" {
			res[rec.Name] = rec
		}
	}
	return res
}

func findPkg(idx *RepoIndex, name string) (Package, bool) {
	for _, p := range idx.Packages {
		if p.Name == name {
			return p, true
		}
	}
	return Package{}, false
}

func cmdList(installedOnly bool) error {
	idx, err := loadIndex()
	if err != nil {
		return err
	}
	inst := loadInstalled()
	for _, p := range idx.Packages {
		rec, ok := inst[p.Name]
		if installedOnly && !ok {
			continue
		}
		status := "available"
		if ok {
			if rec.Version == p.Version {
				status = "installed"
			} else {
				status = "update->" + p.Version
			}
		}
		fmt.Printf("%-26s %-16s %-6s [%s]\n", p.Name, p.Version, p.Category, status)
	}
	return nil
}

func cmdSearch(query string) error {
	idx, err := loadIndex()
	if err != nil {
		return err
	}
	q := strings.ToLower(query)
	inst := loadInstalled()
	count := 0
	for _, p := range idx.Packages {
		if strings.Contains(strings.ToLower(p.Name), q) || strings.Contains(strings.ToLower(p.Description), q) {
			mark := ""
			if _, ok := inst[p.Name]; ok {
				mark = " [installed]"
			}
			fmt.Printf("%-26s %-16s %-5s%s - %s\n", p.Name, p.Version, p.Category, mark, p.Description)
			count++
		}
	}
	if count == 0 {
		fmt.Println("No matching packages found.")
	}
	return nil
}

func cmdInfo(name string) error {
	idx, err := loadIndex()
	if err != nil {
		return err
	}
	p, ok := findPkg(idx, name)
	if !ok {
		return fmt.Errorf("package %q not found in index", name)
	}
	inst := loadInstalled()
	fmt.Printf("Name        : %s\n", p.Name)
	fmt.Printf("Version     : %s\n", p.Version)
	fmt.Printf("Category    : %s\n", p.Category)
	fmt.Printf("Filename    : %s\n", p.Filename)
	fmt.Printf("Size        : %.2f KB\n", float64(p.Size)/1024.0)
	fmt.Printf("SHA256      : %s\n", p.SHA256)
	if len(p.Deps) > 0 {
		fmt.Printf("Depends     : %s\n", strings.Join(p.Deps, ", "))
	} else {
		fmt.Printf("Depends     : none\n")
	}
	fmt.Printf("Description : %s\n", p.Description)
	if rec, ok := inst[p.Name]; ok {
		fmt.Printf("Installed   : %s (%d files)\n", rec.Version, len(rec.Files))
	} else {
		fmt.Printf("Installed   : no\n")
	}
	return nil
}

// Linux terminals report their current width through TIOCGWINSZ.
func columns() int {
	var win [4]uint16
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, os.Stdout.Fd(), syscall.TIOCGWINSZ, uintptr(unsafe.Pointer(&win)))
	if errno != 0 || os.Getenv("TERM") == "dumb" {
		return 0
	}
	if win[1] == 0 {
		return 80
	}
	return int(win[1])
}

type meter struct {
	start, last time.Time
	total, n    int64
}

func (m *meter) draw(done bool) {
	now := time.Now()
	if !done && now.Sub(m.last) < 100*time.Millisecond {
		return
	}
	m.last = now
	width := columns() - 1
	if width < 1 {
		return
	}
	rate := float64(m.n) / math.Max(now.Sub(m.start).Seconds(), 0.001)
	label := formatSize(m.n)
	if m.total > 0 {
		label += " / " + formatSize(m.total)
	}
	speed := formatSize(int64(rate)) + "/s"
	eta := ""
	pct := " --%"
	fraction := 0.0
	if m.total > 0 {
		fraction = math.Min(1, float64(m.n)/float64(m.total))
		pct = fmt.Sprintf("%3d%%", int(100*fraction))
		if rate > 0 && m.total > m.n {
			eta = "ETA " + (time.Duration(math.Ceil(float64(m.total-m.n)/rate)) * time.Second).String()
		}
	}
	tail := ""
	for _, part := range []string{label, speed, eta} {
		if part != "" && len(tail)+len(part)+17 <= width {
			tail += "  " + part
		}
	}
	length := min(50, width-len(pct)-len(tail)-3)
	line := pct
	if length > 0 {
		filled := int(float64(length) * fraction)
		bar := strings.Repeat("=", filled)
		if filled < length {
			bar += ">" + strings.Repeat(" ", length-filled-1)
		}
		line += " [" + bar + "]" + tail
	}
	if len(line) > width {
		line = line[:width]
	}
	fmt.Printf("\r\033[2K%s", line)
}

func (m *meter) Write(p []byte) (int, error) {
	m.n += int64(len(p))
	m.draw(false)
	return len(p), nil
}

func copyDownload(dst io.Writer, resp *http.Response, total int64) error {
	if total <= 0 {
		total = resp.ContentLength
	}
	if columns() == 0 {
		_, err := io.Copy(dst, resp.Body)
		return err
	}
	m := &meter{start: time.Now(), total: total}
	m.draw(false)
	_, err := io.Copy(io.MultiWriter(dst, m), resp.Body)
	m.draw(true)
	fmt.Println()
	return err
}

// Replace a running executable via rename, never by truncating its inode.
func replaceManager(src string) error {
	dest := rootPath("/usr/bin/wcl-pkg")
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	st, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() == 0 {
		return errors.New("invalid wcl-pkg executable")
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.CreateTemp(dir, ".wcl-pkg-*")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	defer out.Close()
	if _, err = io.Copy(out, in); err != nil {
		return err
	}
	if err = out.Chmod(0755); err != nil {
		return err
	}
	if err = out.Sync(); err != nil {
		return err
	}
	if err = out.Close(); err != nil {
		return err
	}
	return os.Rename(out.Name(), dest)
}

func downloadAndVerify(p Package) (string, error) {
	if err := ensureDirs(); err != nil {
		return "", err
	}
	dest := filepath.Join(cacheDir(), p.Filename)
	if st, err := os.Stat(dest); err == nil && st.Size() == p.Size {
		if sum, err := fileSHA256(dest); err == nil && sum == p.SHA256 {
			return dest, nil
		}
	}
	url := getRepoURL() + "/" + strings.TrimLeft(p.URL, "/")
	fmt.Printf("Downloading %s (%s)...\n", p.Filename, formatSize(p.Size))
	resp, err := httpGetWithFallback(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d downloading %s", resp.StatusCode, url)
	}
	tmp := dest + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	copyErr := copyDownload(io.MultiWriter(f, h), resp, p.Size)
	closeErr := f.Close()
	if copyErr != nil {
		os.Remove(tmp)
		return "", copyErr
	}
	if closeErr != nil {
		os.Remove(tmp)
		return "", closeErr
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != p.SHA256 {
		os.Remove(tmp)
		return "", fmt.Errorf("sha256 mismatch for %s: got %s, want %s", p.Filename, got, p.SHA256)
	}
	if err := os.Rename(tmp, dest); err != nil {
		return "", err
	}
	return dest, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isProtected(pkgName, relPath string) bool {
	rel := strings.TrimPrefix(filepath.Clean(relPath), "./")
	rel = strings.TrimPrefix(rel, "/")
	if protectedExact[rel] {
		return true
	}
	for _, px := range protectedPrefixes {
		if pkgName == "wcl-kernel" && (px == "boot/" || px == "lib/modules/" || px == "usr/lib/modules/") {
			continue
		}
		if strings.HasPrefix(rel, px) {
			return true
		}
	}
	return false
}

func installPackage(p Package) error {
	if os.Geteuid() != 0 {
		return errors.New("root privileges required (run with sudo)")
	}
	txzPath, err := downloadAndVerify(p)
	if err != nil {
		return err
	}

	// Stage into temporary directory via `xz -dc | tar -xp` so symlinks, hardlinks, permissions, xattrs are preserved cleanly
	stageDir, err := os.MkdirTemp("", "wcl-pkg-stage-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stageDir)

	xzCmd := exec.Command("xz", "-dc", txzPath)
	tarCmd := exec.Command("tar", "-xp", "--numeric-owner", "-C", stageDir)
	pipe, err := xzCmd.StdoutPipe()
	if err != nil {
		return err
	}
	tarCmd.Stdin = pipe
	var xzErr, tarErr strings.Builder
	xzCmd.Stderr = &xzErr
	tarCmd.Stderr = &tarErr
	if err := xzCmd.Start(); err != nil {
		return fmt.Errorf("xz start failed: %w", err)
	}
	if err := tarCmd.Start(); err != nil {
		_ = xzCmd.Process.Kill()
		return fmt.Errorf("tar start failed: %w", err)
	}
	if err := xzCmd.Wait(); err != nil {
		_ = tarCmd.Wait()
		return fmt.Errorf("xz failed: %v\n%s", err, xzErr.String())
	}
	if err := tarCmd.Wait(); err != nil {
		return fmt.Errorf("extract failed: %v\n%s", err, tarErr.String())
	}

	// Handle Slackware glibc 32-bit/incoming layout and LFS usr-merge (/bin -> usr/bin, /sbin -> usr/sbin)
	fixGlibcAndUsrMerge(p.Name, stageDir)

	// Inspect tar entries to record installed files & handle .new configs
	var installedFiles []string
	var doinstPath = filepath.Join(stageDir, "install", "doinst.sh")
	var hasDoinst bool
	if _, err := os.Stat(doinstPath); err == nil {
		hasDoinst = true
	}

	// Remove protected paths from stageDir before syncing to /
	err = filepath.Walk(stageDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(stageDir, path)
		if err != nil || rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if isProtected(p.Name, relSlash) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			_ = os.Remove(path)
			return nil
		}
		// Handle Slackware *.new config files: if target without .new exists on targetRoot, keep existing config
		if strings.HasSuffix(relSlash, ".new") && !info.IsDir() {
			targetRel := strings.TrimSuffix(relSlash, ".new")
			targetOnRoot := rootPath("/" + targetRel)
			if _, statErr := os.Lstat(targetOnRoot); statErr == nil {
				// Existing config present; do not overwrite it, keep .new alongside
				installedFiles = append(installedFiles, "/"+relSlash)
				return nil
			}
			// No existing config on root: rename in stage so it installs directly
			newStagePath := strings.TrimSuffix(path, ".new")
			if err := os.Rename(path, newStagePath); err == nil {
				installedFiles = append(installedFiles, "/"+targetRel)
				return nil
			}
		}
		if !info.IsDir() {
			installedFiles = append(installedFiles, "/"+relSlash)
		}
		return nil
	})
	if err != nil {
		return err
	}

	// Clean protected dirs in stageDir
	for _, px := range protectedPrefixes {
		if p.Name == "wcl-kernel" && (px == "boot/" || px == "lib/modules/" || px == "usr/lib/modules/") {
			continue
		}
		_ = os.RemoveAll(filepath.Join(stageDir, strings.TrimSuffix(px, "/")))
	}

	if p.Name == "wcl-pkg" {
		if len(installedFiles) != 1 || installedFiles[0] != "/usr/bin/wcl-pkg" {
			return errors.New("unexpected wcl-pkg layout")
		}
		if err := replaceManager(filepath.Join(stageDir, "usr/bin/wcl-pkg")); err != nil {
			return err
		}
	} else {
		// Copy staged tree onto targetRoot using tar pipe directly (no shell dependency)
		tarSrc := exec.Command("tar", "-C", stageDir, "-cf", "-", ".")
		tarDst := exec.Command("tar", "-C", targetRoot, "-xp", "--keep-directory-symlink", "--no-overwrite-dir", "-f", "-")
		cPipe, err := tarSrc.StdoutPipe()
		if err != nil {
			return err
		}
		tarDst.Stdin = cPipe
		var srcErr, dstErr strings.Builder
		tarSrc.Stderr = &srcErr
		tarDst.Stderr = &dstErr
		if err := tarSrc.Start(); err != nil {
			return err
		}
		if err := tarDst.Start(); err != nil {
			_ = tarSrc.Process.Kill()
			return err
		}
		if err := tarSrc.Wait(); err != nil {
			_ = tarDst.Wait()
			return fmt.Errorf("tar src failed: %v\n%s", err, srcErr.String())
		}
		if err := tarDst.Wait(); err != nil {
			return fmt.Errorf("install copy failed: %v\n%s", err, dstErr.String())
		}

	}
	// Run Slackware doinst.sh symlinks if present (only ln -sf lines for safety)
	if hasDoinst {
		if err := applySafeDoinst(txzPath); err != nil {
			fmt.Fprintf(os.Stderr, "warning: doinst symlinks for %s: %v\n", p.Name, err)
		}
	}

	sort.Strings(installedFiles)
	rec := InstalledRecord{
		Name:        p.Name,
		Version:     p.Version,
		Filename:    p.Filename,
		SHA256:      p.SHA256,
		InstalledAt: time.Now().UTC().Format(time.RFC3339),
		Files:       installedFiles,
	}
	recBytes, _ := json.MarshalIndent(rec, "", "  ")
	recPath := filepath.Join(installedDir(), p.Name+".json")
	if err := os.WriteFile(recPath, recBytes, 0644); err != nil {
		return err
	}
	fmt.Printf("Installed %s (%s) [%d files]\n", p.Name, p.Version, len(installedFiles))
	return nil
}

func isSymlinkPath(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && (fi.Mode()&os.ModeSymlink) != 0
}

func mergeStageDir(srcDir, dstDir string) {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return
	}
	_ = os.MkdirAll(dstDir, 0755)
	for _, e := range entries {
		src := filepath.Join(srcDir, e.Name())
		dst := filepath.Join(dstDir, e.Name())
		// If dst is a symlink pointing back to /bin/<name> or /sbin/<name>, remove it before moving real file
		if dstInfo, err := os.Lstat(dst); err == nil && (dstInfo.Mode()&os.ModeSymlink) != 0 {
			_ = os.Remove(dst)
		}
		// If src is a symlink pointing to the same basename in usr/bin or bin, skip to prevent loops
		if srcInfo, err := os.Lstat(src); err == nil && (srcInfo.Mode()&os.ModeSymlink) != 0 {
			if target, err := os.Readlink(src); err == nil && filepath.Base(target) == e.Name() {
				_ = os.Remove(src)
				continue
			}
		}
		_ = os.Rename(src, dst)
	}
	_ = os.RemoveAll(srcDir)
}

func isELF32(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [5]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return false
	}
	// 0x7f 'E' 'L' 'F' and EI_CLASS == 1 (ELFCLASS32)
	return hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F' && hdr[4] == 1
}

func stripELF32InDir(dir string) {
	if _, err := os.Stat(dir); err != nil {
		return
	}
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		if isELF32(path) {
			_ = os.Remove(path)
		}
		return nil
	})
}

func mergeTreeOverwrite(srcDir, dstDir string) {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return
	}
	_ = os.MkdirAll(dstDir, 0755)
	for _, e := range entries {
		src := filepath.Join(srcDir, e.Name())
		dst := filepath.Join(dstDir, e.Name())
		srcInfo, err := os.Lstat(src)
		if err != nil {
			continue
		}
		if srcInfo.IsDir() {
			if dstInfo, err := os.Lstat(dst); err == nil && dstInfo.IsDir() {
				mergeTreeOverwrite(src, dst)
				_ = os.RemoveAll(src)
				continue
			}
		}
		_ = os.RemoveAll(dst)
		_ = os.Rename(src, dst)
	}
	_ = os.RemoveAll(srcDir)
}

func fixGlibcAndUsrMerge(pkgName, stageDir string) {
	// Strip all 32-bit ELF binaries/libraries from Slackware64 multilib packages (glibc, gcc, libxcrypt, etc.)
	for _, sub := range []string{"lib", "usr/lib", "lib64", "usr/lib64"} {
		stripELF32InDir(filepath.Join(stageDir, sub))
	}

	if pkgName == "glibc" {
		// Remove 32-bit compat /lib from Slackware64 glibc so it never overwrites 64-bit /usr/lib on LFS
		_ = os.RemoveAll(filepath.Join(stageDir, "lib"))
		// Promote 64-bit libraries from lib64/incoming/ to lib64/ (and usr/lib/ on usr-merge LFS)
		incDir := filepath.Join(stageDir, "lib64", "incoming")
		if entries, err := os.ReadDir(incDir); err == nil {
			dstLib64 := filepath.Join(stageDir, "lib64")
			dstUsrLib := filepath.Join(stageDir, "usr", "lib")
			usrMergeLib := isSymlinkPath(rootPath("/lib"))
			if usrMergeLib {
				_ = os.MkdirAll(dstUsrLib, 0755)
			}
			for _, e := range entries {
				src := filepath.Join(incDir, e.Name())
				if usrMergeLib {
					if data, err := os.ReadFile(src); err == nil {
						fi, _ := os.Stat(src)
						mode := os.FileMode(0755)
						if fi != nil {
							mode = fi.Mode()
						}
						_ = os.WriteFile(filepath.Join(dstUsrLib, e.Name()), data, mode)
					}
				}
				_ = os.Rename(src, filepath.Join(dstLib64, e.Name()))
			}
			_ = os.RemoveAll(incDir)
		}
	}

	// If target has /usr/lib64 -> lib symlink, merge 64-bit usr/lib64 OVER usr/lib so 64-bit .so/.a always win
	if isSymlinkPath(rootPath("/usr/lib64")) {
		usrLib64 := filepath.Join(stageDir, "usr", "lib64")
		usrLib := filepath.Join(stageDir, "usr", "lib")
		if _, err := os.Stat(usrLib64); err == nil {
			mergeTreeOverwrite(usrLib64, usrLib)
		}
	}

	if isSymlinkPath(rootPath("/bin")) {
		mergeStageDir(filepath.Join(stageDir, "bin"), filepath.Join(stageDir, "usr", "bin"))
	}
	if isSymlinkPath(rootPath("/sbin")) {
		mergeStageDir(filepath.Join(stageDir, "sbin"), filepath.Join(stageDir, "usr", "sbin"))
	}
}

func canonicalRelPath(p string, usrBin, usrSbin, usrLib, usrLib64 bool) string {
	c := strings.TrimPrefix(filepath.Clean("/"+p), "/")
	if usrBin && (c == "bin" || strings.HasPrefix(c, "bin/")) {
		c = "usr/" + c
	}
	if usrSbin && (c == "sbin" || strings.HasPrefix(c, "sbin/")) {
		c = "usr/" + c
	}
	if usrLib && (c == "lib" || strings.HasPrefix(c, "lib/")) {
		c = "usr/" + c
	}
	if usrLib64 && (c == "usr/lib64" || strings.HasPrefix(c, "usr/lib64/")) {
		c = "usr/lib" + strings.TrimPrefix(c, "usr/lib64")
	}
	return c
}

// applySafeDoinst parses Slackware's install/doinst.sh symlink commands directly in Go
// and skips any self-loops, usr-merge loops, protected paths, or dangling targets.
func applySafeDoinst(txzPath string) error {
	xzCmd := exec.Command("xz", "-dc", txzPath)
	tarCmd := exec.Command("tar", "-xOf", "-", "install/doinst.sh")
	pipe, err := xzCmd.StdoutPipe()
	if err != nil {
		return nil
	}
	tarCmd.Stdin = pipe
	if err := xzCmd.Start(); err != nil {
		return nil
	}
	out, err := tarCmd.Output()
	_ = xzCmd.Wait()
	if err != nil || len(out) == 0 {
		return nil
	}

	usrBin := isSymlinkPath(rootPath("/bin"))
	usrSbin := isSymlinkPath(rootPath("/sbin"))
	usrLib := isSymlinkPath(rootPath("/lib"))
	usrLib64 := isSymlinkPath(rootPath("/usr/lib64"))

	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		// Match: ( cd <dir> ; rm -rf <link> ) / ( cd <dir> ; ln -sf <target> <link> )
		if !strings.HasPrefix(ln, "( cd ") || !strings.Contains(ln, "ln -sf ") || strings.Contains(ln, "..") {
			continue
		}
		inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(ln, "("), ")"))
		parts := strings.Split(inner, ";")
		var cdDir, linkTarget, linkName string
		for _, part := range parts {
			fields := strings.Fields(strings.TrimSpace(part))
			if len(fields) == 2 && fields[0] == "cd" {
				cdDir = fields[1]
			} else if len(fields) == 4 && fields[0] == "ln" && fields[1] == "-sf" {
				linkTarget = fields[2]
				linkName = fields[3]
			}
		}
		if cdDir == "" || linkTarget == "" || linkName == "" {
			continue
		}

		// Canonicalize link location and target location
		linkRel := canonicalRelPath(filepath.Join(cdDir, linkName), usrBin, usrSbin, usrLib, usrLib64)
		var targetRel string
		if strings.HasPrefix(linkTarget, "/") {
			targetRel = canonicalRelPath(linkTarget, usrBin, usrSbin, usrLib, usrLib64)
		} else {
			targetRel = canonicalRelPath(filepath.Join(cdDir, linkTarget), usrBin, usrSbin, usrLib, usrLib64)
		}

		// Skip protected paths
		if isProtected("", linkRel) {
			continue
		}
		// Skip self-loops and usr-merge loops (e.g. usr/bin/tar -> /bin/tar or usr/bin/loginctl -> /usr/bin/loginctl)
		if linkRel == targetRel {
			continue
		}
		// Skip dangling symlinks (target does not exist on targetRoot)
		if _, err := os.Lstat(rootPath("/" + targetRel)); err != nil {
			continue
		}
		// Never overwrite an existing regular file with a symlink pointing to the same basename
		linkAbs := rootPath("/" + linkRel)
		if fi, err := os.Lstat(linkAbs); err == nil && fi.Mode().IsRegular() && filepath.Base(targetRel) == filepath.Base(linkRel) {
			continue
		}

		_ = os.MkdirAll(filepath.Dir(linkAbs), 0755)
		_ = os.Remove(linkAbs)
		_ = os.Symlink(linkTarget, linkAbs)
	}
	return nil
}

func ensureLib64InLdSoConf() {
	conf := rootPath("/etc/ld.so.conf")
	b, err := os.ReadFile(conf)
	if err != nil {
		return
	}
	txt := string(b)
	var add []string
	for _, dir := range []string{"/lib64", "/usr/lib64"} {
		if !strings.Contains(txt, dir) {
			add = append(add, dir)
		}
	}
	if len(add) > 0 {
		if len(txt) > 0 && !strings.HasSuffix(txt, "\n") {
			txt += "\n"
		}
		txt += strings.Join(add, "\n") + "\n"
		_ = os.WriteFile(conf, []byte(txt), 0644)
	}
}

func runLdconfig() {
	ensureLib64InLdSoConf()
	if targetRoot == "/" {
		_ = exec.Command("ldconfig").Run()
	} else {
		_ = exec.Command("ldconfig", "-r", targetRoot).Run()
	}
}

func confirmPrompt(prompt string, defaultYes bool) bool {
	fmt.Print(prompt)
	reader := bufio.NewReader(os.Stdin)
	ans, err := reader.ReadString('\n')
	if err != nil {
		return false
	}
	ans = strings.ToLower(strings.TrimSpace(ans))
	if ans == "" {
		return defaultYes
	}
	return ans == "y" || ans == "yes"
}

func formatSize(bytes int64) string {
	if bytes < 1024 {
		return fmt.Sprintf("%d B", bytes)
	}
	if bytes < 1024*1024 {
		return fmt.Sprintf("%.1f KB", float64(bytes)/1024.0)
	}
	return fmt.Sprintf("%.2f MB", float64(bytes)/(1024.0*1024.0))
}

func resolveDeps(idx *RepoIndex, inst map[string]InstalledRecord, names []string) ([]Package, error) {
	byName := make(map[string]Package, len(idx.Packages))
	for _, p := range idx.Packages {
		byName[p.Name] = p
	}
	explicit := make(map[string]bool, len(names))
	for _, n := range names {
		explicit[n] = true
	}

	var order []Package
	state := make(map[string]int) // 0=unvisited, 1=visiting, 2=done

	var visit func(string) error
	visit = func(name string) error {
		if state[name] != 0 {
			return nil
		}
		p, ok := byName[name]
		if !ok {
			if explicit[name] {
				return fmt.Errorf("package %q not found", name)
			}
			return nil
		}
		// Skip already-installed dependencies unless explicitly requested
		if !explicit[name] {
			if rec, ok := inst[name]; ok && rec.Version == p.Version {
				state[name] = 2
				return nil
			}
		}
		state[name] = 1
		for _, dep := range p.Deps {
			if err := visit(dep); err != nil {
				return err
			}
		}
		state[name] = 2
		order = append(order, p)
		return nil
	}

	for _, n := range names {
		if err := visit(n); err != nil {
			return nil, err
		}
	}
	return order, nil
}

func cmdInstall(names []string, autoYes bool) error {
	if len(names) == 0 {
		return errors.New("usage: wcl-pkg install [-y] <pkg>...")
	}
	idx, err := loadIndex()
	if err != nil {
		return err
	}
	inst := loadInstalled()
	pkgs, err := resolveDeps(idx, inst, names)
	if err != nil {
		return err
	}
	var totalBytes int64
	for _, p := range pkgs {
		totalBytes += p.Size
	}
	fmt.Println("Packages to install:")
	for _, p := range pkgs {
		fmt.Printf("  %s (%s) [%s]\n", p.Name, p.Version, formatSize(p.Size))
	}
	fmt.Printf("Total download size: %s\n", formatSize(totalBytes))
	if !autoYes && !confirmPrompt("You would install packages? [Y/n]: ", true) {
		fmt.Println("Aborted.")
		return nil
	}
	for _, p := range pkgs {
		if err := installPackage(p); err != nil {
			return err
		}
	}
	runLdconfig()
	return nil
}

func cmdUpdate(args []string, autoYes bool) error {
	if err := cmdSync(); err != nil {
		return err
	}
	idx, err := loadIndex()
	if err != nil {
		return err
	}
	inst := loadInstalled()
	// Standalone installations on the live system have no package record.
	if targetRoot == "/" {
		if _, ok := inst["wcl-pkg"]; !ok {
			if st, e := os.Stat("/usr/bin/wcl-pkg"); e == nil && st.Mode().IsRegular() {
				inst["wcl-pkg"] = InstalledRecord{Name: "wcl-pkg", Version: version + "-1"}
			}
		}
	}
	if len(inst) == 0 {
		fmt.Println("No packages installed via wcl-pkg yet.")
		return nil
	}
	var toUpdate []Package
	var totalBytes int64
	updateAll := len(args) == 0 || (len(args) == 1 && args[0] == "all")
	wanted := make(map[string]bool)
	for _, a := range args {
		wanted[a] = true
	}
	for name, rec := range inst {
		if !updateAll && !wanted[name] {
			continue
		}
		p, ok := findPkg(idx, name)
		if ok && p.Version != rec.Version {
			toUpdate = append(toUpdate, p)
			totalBytes += p.Size
		}
	}
	if len(toUpdate) == 0 {
		fmt.Println("Everything is up to date.")
		return nil
	}
	sort.Slice(toUpdate, func(i, j int) bool { return toUpdate[i].Name < toUpdate[j].Name })
	fmt.Println("Packages to update:")
	for _, p := range toUpdate {
		fmt.Printf("  %s (%s -> %s) [%s]\n", p.Name, inst[p.Name].Version, p.Version, formatSize(p.Size))
	}
	fmt.Printf("Total download size: %s\n", formatSize(totalBytes))
	if !autoYes && !confirmPrompt("You would update packages? [Y/n]: ", true) {
		fmt.Println("Aborted.")
		return nil
	}
	for _, p := range toUpdate {
		if err := installPackage(p); err != nil {
			return err
		}
	}
	runLdconfig()
	return nil
}

func cmdRemove(names []string, autoYes bool) error {
	if len(names) == 0 {
		return errors.New("usage: wcl-pkg remove [-y] <pkg>...")
	}
	if os.Geteuid() != 0 {
		return errors.New("root privileges required (run with sudo)")
	}
	fmt.Println("Packages to remove:")
	for _, name := range names {
		fmt.Printf("  %s\n", name)
	}
	if !autoYes && !confirmPrompt("You would remove packages? [y/N]: ", false) {
		fmt.Println("Aborted.")
		return nil
	}
	for _, name := range names {
		recPath := filepath.Join(installedDir(), name+".json")
		b, err := os.ReadFile(recPath)
		if err != nil {
			return fmt.Errorf("package %q is not installed via wcl-pkg", name)
		}
		var rec InstalledRecord
		if err := json.Unmarshal(b, &rec); err != nil {
			return err
		}
		removed := 0
		for _, f := range rec.Files {
			rel := strings.TrimPrefix(f, "/")
			if isProtected(name, rel) {
				continue
			}
			if err := os.Remove(rootPath(f)); err == nil {
				removed++
			}
		}
		_ = os.Remove(recPath)
		fmt.Printf("Removed %s (%d files deleted)\n", name, removed)
	}
	runLdconfig()
	return nil
}

func usage() {
	fmt.Printf(`wcl-pkg %s - White Cat Linux package manager (repo: %s)

Usage:
  wcl-pkg [--root <dir>] <command>

  sync                          Update local package index
  list [--installed]            List available or installed packages
  search <query>                Search packages by name or description
  info <pkg>                    Show package details
  install [-y] <pkg>...         Download, verify SHA256, and install packages
  update [-y] [pkg...|all]      Update installed packages including wcl-pkg
  remove [-y] <pkg>...          Remove installed package files
`, version, getRepoURL())
}

func parseGlobalFlags(raw []string) []string {
	var out []string
	for i := 0; i < len(raw); i++ {
		a := raw[i]
		if a == "--root" && i+1 < len(raw) {
			targetRoot = filepath.Clean(raw[i+1])
			i++
			continue
		}
		if strings.HasPrefix(a, "--root=") {
			targetRoot = filepath.Clean(strings.TrimPrefix(a, "--root="))
			continue
		}
		out = append(out, a)
	}
	return out
}

func splitYesFlag(args []string) ([]string, bool) {
	var clean []string
	autoYes := false
	for _, a := range args {
		if a == "-y" || a == "--yes" {
			autoYes = true
			continue
		}
		clean = append(clean, a)
	}
	return clean, autoYes
}

func main() {
	rest := parseGlobalFlags(os.Args[1:])
	if len(rest) < 1 {
		usage()
		os.Exit(1)
	}
	cmd := rest[0]
	args, autoYes := splitYesFlag(rest[1:])
	var err error
	switch cmd {
	case "sync":
		err = cmdSync()
	case "list":
		installedOnly := len(args) > 0 && (args[0] == "--installed" || args[0] == "-i")
		err = cmdList(installedOnly)
	case "search":
		if len(args) < 1 {
			err = errors.New("usage: wcl-pkg search <query>")
		} else {
			err = cmdSearch(args[0])
		}
	case "info":
		if len(args) < 1 {
			err = errors.New("usage: wcl-pkg info <pkg>")
		} else {
			err = cmdInfo(args[0])
		}
	case "install":
		err = cmdInstall(args, autoYes)
	case "update":
		err = cmdUpdate(args, autoYes)
	case "remove":
		err = cmdRemove(args, autoYes)
	case "-h", "--help", "help":
		usage()
	case "-v", "--version", "version":
		fmt.Println("wcl-pkg", version)
	default:
		usage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
