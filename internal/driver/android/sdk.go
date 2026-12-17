package android

import (
	"archive/zip"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Android SDK packages are installed the way sdkmanager lays them out
// (<sdk_root>/emulator, <sdk_root>/system-images/android-35/google_apis_playstore/x86_64),
// so an SDK installed by an admin with sdkmanager works as well. The agent
// only downloads missing packages, and only if the node config accepts the
// Android SDK license terms (accept_android_sdk_license): Google's
// repository attaches its license to every package and sdkmanager asks for
// it interactively. Installed packages are never updated in place: AVDs keep
// qcow2 overlays that point at the system image files.

// defaultSDKRepository is Google's SDK repository (as used by sdkmanager).
const defaultSDKRepository = "https://dl.google.com/android/repository/"

// sdkPackage is one <remotePackage> of a repository manifest.
type sdkPackage struct {
	Path     string `xml:"path,attr"`
	Revision struct {
		Major   int `xml:"major"`
		Minor   int `xml:"minor"`
		Micro   int `xml:"micro"`
		Preview int `xml:"preview"`
	} `xml:"revision"`
	License struct {
		Ref string `xml:"ref,attr"`
	} `xml:"uses-license"`
	Channel struct {
		Ref string `xml:"ref,attr"`
	} `xml:"channelRef"`
	Archives []sdkArchive `xml:"archives>archive"`
}

type sdkArchive struct {
	Size     int64  `xml:"complete>size"`
	Checksum string `xml:"complete>checksum"`
	URL      string `xml:"complete>url"`
	HostOS   string `xml:"host-os"`
	HostArch string `xml:"host-arch"`
}

type sdkManifest struct {
	Channels []struct {
		ID   string `xml:"id,attr"`
		Name string `xml:",chardata"`
	} `xml:"channel"`
	Packages []sdkPackage `xml:"remotePackage"`
}

// sdkHost returns the repository's host-os / host-arch names for this host.
func sdkHost() (osName, arch string) {
	osName = runtime.GOOS
	if osName == "darwin" {
		osName = "macosx"
	}
	switch runtime.GOARCH {
	case "amd64":
		arch = "x64"
	case "arm64":
		arch = "aarch64"
	default:
		arch = runtime.GOARCH
	}
	return osName, arch
}

func (p *sdkPackage) newer(o *sdkPackage) bool {
	a, b := p.Revision, o.Revision
	if a.Major != b.Major {
		return a.Major > b.Major
	}
	if a.Minor != b.Minor {
		return a.Minor > b.Minor
	}
	if a.Micro != b.Micro {
		return a.Micro > b.Micro
	}
	// A preview (rc) is older than the release without one.
	if (a.Preview == 0) != (b.Preview == 0) {
		return a.Preview == 0
	}
	return a.Preview > b.Preview
}

// pick returns the newest stable package with path and an archive for the
// host (archives without host-os are host independent, e.g. system images).
func (m *sdkManifest) pick(path, hostOS, hostArch string) (*sdkPackage, *sdkArchive, error) {
	stable := map[string]bool{}
	for _, c := range m.Channels {
		if strings.TrimSpace(c.Name) == "stable" {
			stable[c.ID] = true
		}
	}
	var best *sdkPackage
	var bestArc *sdkArchive
	for i := range m.Packages {
		p := &m.Packages[i]
		if p.Path != path || p.Revision.Preview != 0 {
			continue
		}
		if p.Channel.Ref != "" && len(stable) > 0 && !stable[p.Channel.Ref] {
			continue
		}
		for j := range p.Archives {
			a := &p.Archives[j]
			if a.HostOS != "" && a.HostOS != hostOS {
				continue
			}
			if a.HostArch != "" && a.HostArch != hostArch {
				continue
			}
			if best == nil || p.newer(best) {
				best, bestArc = p, a
			}
			break
		}
	}
	if best == nil {
		return nil, nil, fmt.Errorf("the Android SDK repository has no stable package %q for %s/%s", path, hostOS, hostArch)
	}
	return best, bestArc, nil
}

// sysImgPathRE matches system-images;<platform>;<tag>;<abi>.
var sysImgPathRE = regexp.MustCompile(`^system-images;(android-[A-Za-z0-9._-]+);([a-z0-9_]+);(x86_64|x86|arm64-v8a|armeabi-v7a)$`)

// sysImage is a parsed system image package path.
type sysImage struct {
	Path, Platform, Tag, ABI string
}

func parseSysImage(path string) (sysImage, error) {
	m := sysImgPathRE.FindStringSubmatch(path)
	if m == nil {
		return sysImage{}, fmt.Errorf("invalid system image package %q (want system-images;android-<api>;<tag>;<abi>)", path)
	}
	return sysImage{Path: path, Platform: m[1], Tag: m[2], ABI: m[3]}, nil
}

// Dir is the package directory below the SDK root.
func (s sysImage) Dir() string { return filepath.Join("system-images", s.Platform, s.Tag, s.ABI) }

// PlayStore reports whether the image has the Play Store.
func (s sysImage) PlayStore() bool { return strings.HasPrefix(s.Tag, "google_apis_playstore") }

// manifest is the repository manifest listing the image's tag.
func (s sysImage) manifest() string {
	dir := s.Tag
	switch {
	case strings.HasPrefix(s.Tag, "google_apis_playstore"):
		dir = "google_apis_playstore"
	case strings.HasPrefix(s.Tag, "google_apis"):
		dir = "google_apis"
	case s.Tag == "default":
		dir = "android"
	}
	return "sys-img/" + dir + "/sys-img2-3.xml"
}

// sdk installs packages below root.
type sdk struct {
	root        string
	repo        string // base URL, ends with "/"
	accept      bool
	client      *http.Client
	hostOS      string
	hostArch    string
	mu          sync.Mutex
	installing  map[string]*sync.Mutex
	logLicenses func(pkg, license string)
	// allowHTTP permits a plain http repository (tests only).
	allowHTTP bool
}

func newSDK(root, repo string, accept bool) *sdk {
	if repo == "" {
		repo = defaultSDKRepository
	}
	if !strings.HasSuffix(repo, "/") {
		repo += "/"
	}
	hostOS, hostArch := sdkHost()
	return &sdk{
		root: root, repo: repo, accept: accept, hostOS: hostOS, hostArch: hostArch,
		client:     &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, ResponseHeaderTimeout: 60 * time.Second}},
		installing: map[string]*sync.Mutex{},
	}
}

func (s *sdk) emulatorBin() string { return filepath.Join(s.root, "emulator", "emulator") }

func (s *sdk) lock(key string) func() {
	s.mu.Lock()
	m := s.installing[key]
	if m == nil {
		m = &sync.Mutex{}
		s.installing[key] = m
	}
	s.mu.Unlock()
	m.Lock()
	return m.Unlock
}

// ensureEmulator installs the "emulator" package if <root>/emulator/emulator is missing.
func (s *sdk) ensureEmulator(ctx context.Context, progress func(string)) error {
	return s.ensure(ctx, "emulator", "repository2-3.xml", "emulator", s.emulatorBin(), progress)
}

// ensureSysImage installs a system image package if its directory is missing.
func (s *sdk) ensureSysImage(ctx context.Context, img sysImage, progress func(string)) error {
	return s.ensure(ctx, img.Path, img.manifest(), img.Dir(), filepath.Join(s.root, img.Dir(), "system.img"), progress)
}

func (s *sdk) ensure(ctx context.Context, pkgPath, manifest, dir, marker string, progress func(string)) error {
	if _, err := os.Stat(marker); err == nil {
		return nil
	}
	unlock := s.lock(dir)
	defer unlock()
	if _, err := os.Stat(marker); err == nil {
		return nil
	}
	if !s.accept {
		return fmt.Errorf("Android SDK package %q is not installed in %s: install it with sdkmanager, or set accept_android_sdk_license: true in the node config "+
			"(you accept the Android SDK license terms, https://developer.android.com/studio/terms) to let the agent download it", pkgPath, s.root)
	}
	if !s.allowHTTP && !strings.HasPrefix(s.repo, "https://") {
		return fmt.Errorf("Android SDK package %q is not installed and the repository %q is not https: the download would be unauthenticated (its checksums come from the same server)", pkgPath, s.repo)
	}
	m, err := s.fetchManifest(ctx, manifest)
	if err != nil {
		return err
	}
	pkg, arc, err := m.pick(pkgPath, s.hostOS, s.hostArch)
	if err != nil {
		return err
	}
	if s.logLicenses != nil {
		s.logLicenses(pkgPath, pkg.License.Ref)
	}
	base := s.repo + manifest[:strings.LastIndex(manifest, "/")+1]
	url := arc.URL
	if !strings.HasPrefix(url, "https://") {
		if strings.Contains(url, "://") || strings.Contains(url, "..") {
			return fmt.Errorf("unexpected archive URL %q in the SDK repository", url)
		}
		url = base + url
	}
	if err := os.MkdirAll(s.root, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(s.root, ".install-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	zipPath := filepath.Join(tmp, "package.zip")
	if err := s.download(ctx, url, zipPath, arc, func(done int64) {
		if progress != nil && arc.Size > 0 {
			progress(fmt.Sprintf("Downloading %s (%d%%)", pkgPath, done*100/arc.Size))
		}
	}); err != nil {
		return err
	}
	if progress != nil {
		progress("Unpacking " + pkgPath)
	}
	out := filepath.Join(tmp, "out")
	if err := unzip(zipPath, out); err != nil {
		return fmt.Errorf("unpack %s: %w", pkgPath, err)
	}
	os.Remove(zipPath)
	// Archives contain one top-level directory (emulator/, x86_64/).
	src := out
	if entries, err := os.ReadDir(out); err == nil && len(entries) == 1 && entries[0].IsDir() {
		src = filepath.Join(out, entries[0].Name())
	}
	dst := filepath.Join(s.root, dir)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	// A half-installed directory (no marker) is replaced.
	if err := os.RemoveAll(dst); err != nil {
		return err
	}
	if err := os.Rename(src, dst); err != nil {
		return err
	}
	if _, err := os.Stat(marker); err != nil {
		return fmt.Errorf("package %s installed, but %s is missing", pkgPath, marker)
	}
	return nil
}

func (s *sdk) fetchManifest(ctx context.Context, name string) (*sdkManifest, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.repo+name, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("SDK repository: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("SDK repository %s: %s", name, resp.Status)
	}
	var m sdkManifest
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&m); err != nil {
		return nil, fmt.Errorf("SDK repository %s: %w", name, err)
	}
	return &m, nil
}

// download fetches url to dst and verifies size and SHA-1 (the only
// checksum Google's repository publishes).
func (s *sdk) download(ctx context.Context, url, dst string, arc *sdkArchive, progress func(int64)) error {
	if arc.Checksum == "" {
		return fmt.Errorf("SDK archive %s has no checksum", url)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: %s", url, resp.Status)
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha1.New()
	var done int64
	last := time.Time{}
	buf := make([]byte, 1<<20)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, err := f.Write(buf[:n]); err != nil {
				return err
			}
			h.Write(buf[:n])
			done += int64(n)
			if time.Since(last) > 2*time.Second {
				last = time.Now()
				progress(done)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return fmt.Errorf("download %s: %w", url, rerr)
		}
	}
	if arc.Size > 0 && done != arc.Size {
		return fmt.Errorf("download %s: got %d bytes, want %d", url, done, arc.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, arc.Checksum) {
		return fmt.Errorf("download %s: sha1 %s, want %s", url, got, arc.Checksum)
	}
	return f.Close()
}

// unzip extracts archive into dst, keeping file modes and symlinks that stay
// inside dst (the emulator package needs both). All file system access goes
// through an os.Root, which refuses to leave dst even through chains of
// symlinks created earlier by the same archive (a lexical check of each
// link target is not enough: l1 -> .. followed by l2 -> d/l1/../.. passes
// it). Symlink targets are additionally checked lexically, so the
// extracted tree never contains a link that points outside.
func unzip(archive, dst string) error {
	r, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer r.Close()
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	root, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, f := range r.File {
		name := filepath.FromSlash(f.Name)
		if filepath.IsAbs(name) || !filepath.IsLocal(name) {
			return fmt.Errorf("illegal path %q", f.Name)
		}
		mode := f.Mode()
		switch {
		case mode.IsDir():
			if err := root.MkdirAll(name, 0o755); err != nil {
				return fmt.Errorf("extract %q: %w", f.Name, err)
			}
			continue
		case mode&os.ModeSymlink != 0:
			rc, err := f.Open()
			if err != nil {
				return err
			}
			target, err := io.ReadAll(io.LimitReader(rc, 4096))
			rc.Close()
			if err != nil {
				return err
			}
			t := string(target)
			if filepath.IsAbs(t) || !filepath.IsLocal(filepath.Join(filepath.Dir(name), t)) {
				return fmt.Errorf("illegal symlink %q -> %q", f.Name, t)
			}
			if err := root.MkdirAll(filepath.Dir(name), 0o755); err != nil {
				return fmt.Errorf("extract %q: %w", f.Name, err)
			}
			if err := root.Symlink(t, name); err != nil {
				return fmt.Errorf("extract %q: %w", f.Name, err)
			}
			continue
		case !mode.IsRegular():
			continue
		}
		if err := root.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			return fmt.Errorf("extract %q: %w", f.Name, err)
		}
		if err := extractFile(root, f, name, mode.Perm()|0o600); err != nil {
			return fmt.Errorf("extract %q: %w", f.Name, err)
		}
	}
	return nil
}

func extractFile(root *os.Root, f *zip.File, p string, perm os.FileMode) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	out, err := root.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm&0o755|0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, rc); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
