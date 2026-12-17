package android

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testManifest = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<sdk:sdk-repository xmlns:sdk="http://schemas.android.com/sdk/android/repo/repository2/03" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <license id="android-sdk-license" type="text">Terms</license>
  <channel id="channel-0">stable</channel>
  <channel id="channel-2">dev</channel>
  <remotePackage path="emulator">
    <revision><major>37</major><minor>4</minor><micro>3</micro></revision>
    <uses-license ref="android-sdk-preview-license"/>
    <channelRef ref="channel-2"/>
    <archives><archive><complete><size>1</size><checksum type="sha1">00</checksum><url>emulator-dev.zip</url></complete><host-os>linux</host-os><host-arch>x64</host-arch></archive></archives>
  </remotePackage>
  <remotePackage path="emulator">
    <revision><major>37</major><minor>3</minor><micro>10</micro></revision>
    <uses-license ref="android-sdk-license"/>
    <channelRef ref="channel-0"/>
    <archives>
      <archive><complete><size>%d</size><checksum type="sha1">%s</checksum><url>emulator-linux.zip</url></complete><host-os>linux</host-os><host-arch>x64</host-arch></archive>
      <archive><complete><size>1</size><checksum type="sha1">00</checksum><url>emulator-darwin.zip</url></complete><host-os>macosx</host-os><host-arch>aarch64</host-arch></archive>
    </archives>
  </remotePackage>
  <remotePackage path="emulator">
    <revision><major>36</major></revision>
    <uses-license ref="android-sdk-license"/>
    <channelRef ref="channel-0"/>
    <archives><archive><complete><size>1</size><checksum type="sha1">00</checksum><url>emulator-old.zip</url></complete><host-os>linux</host-os><host-arch>x64</host-arch></archive></archives>
  </remotePackage>
</sdk:sdk-repository>`

const testSysImgManifest = `<sys-img:sdk-sys-img xmlns:sys-img="http://schemas.android.com/sdk/android/repo/sys-img2/03">
  <channel id="channel-0">stable</channel>
  <remotePackage path="system-images;android-35;google_apis_playstore;x86_64">
    <revision><major>9</major></revision>
    <uses-license ref="android-sdk-license"/>
    <channelRef ref="channel-0"/>
    <archives><archive><complete><size>%d</size><checksum type="sha1">%s</checksum><url>x86_64-35_r09.zip</url></complete></archive></archives>
  </remotePackage>
</sys-img:sdk-sys-img>`

type zipEntry struct {
	name, body string
	mode       os.FileMode
}

func makeZip(t *testing.T, entries []zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		h.SetMode(e.mode)
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(e.body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sum(b []byte) string { h := sha1.Sum(b); return hex.EncodeToString(h[:]) }

func TestManifestPick(t *testing.T) {
	m := &sdkManifest{}
	if err := xmlDecode(fmt.Sprintf(testManifest, 1, "ab"), m); err != nil {
		t.Fatal(err)
	}
	p, a, err := m.pick("emulator", "linux", "x64")
	if err != nil || a.URL != "emulator-linux.zip" || p.Revision.Minor != 3 || p.License.Ref != "android-sdk-license" {
		t.Fatalf("%+v %+v %v", p, a, err)
	}
	if _, a, _ := m.pick("emulator", "macosx", "aarch64"); a == nil || a.URL != "emulator-darwin.zip" {
		t.Fatal(a)
	}
	if _, _, err := m.pick("emulator", "linux", "aarch64"); err == nil {
		t.Fatal("no linux arm64 emulator expected")
	}
}

func TestParseSysImage(t *testing.T) {
	img, err := parseSysImage("system-images;android-35;google_apis_playstore;x86_64")
	if err != nil || img.Dir() != filepath.Join("system-images", "android-35", "google_apis_playstore", "x86_64") || !img.PlayStore() ||
		img.manifest() != "sys-img/google_apis_playstore/sys-img2-3.xml" {
		t.Fatal(img, err)
	}
	if img, _ := parseSysImage("system-images;android-36.1;google_apis;arm64-v8a"); img.manifest() != "sys-img/google_apis/sys-img2-3.xml" || img.PlayStore() {
		t.Fatal(img)
	}
	for _, bad := range []string{"", "emulator", "system-images;../x;google_apis;x86_64", "system-images;android-35;google apis;x86_64", "system-images;android-35;default;mips"} {
		if _, err := parseSysImage(bad); err == nil {
			t.Error("accepted", bad)
		}
	}
}

func TestSDKInstall(t *testing.T) {
	emuZip := makeZip(t, []zipEntry{
		{"emulator/", "", os.ModeDir | 0o755},
		{"emulator/emulator", "#!/bin/sh\n", 0o755},
		{"emulator/lib64/libfoo.so.1", "lib", 0o644},
		{"emulator/lib64/libfoo.so", "libfoo.so.1", os.ModeSymlink | 0o777},
	})
	imgZip := makeZip(t, []zipEntry{{"x86_64/system.img", "img", 0o644}, {"x86_64/source.properties", "Pkg.Revision=9", 0o644}})
	var hits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.URL.Path)
		switch r.URL.Path {
		case "/repo/repository2-3.xml":
			fmt.Fprintf(w, testManifest, len(emuZip), sum(emuZip))
		case "/repo/emulator-linux.zip":
			w.Write(emuZip)
		case "/repo/sys-img/google_apis_playstore/sys-img2-3.xml":
			fmt.Fprintf(w, testSysImgManifest, len(imgZip), sum(imgZip))
		case "/repo/sys-img/google_apis_playstore/x86_64-35_r09.zip":
			w.Write(imgZip)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	root := t.TempDir()

	s := newSDK(root, srv.URL+"/repo", false)
	s.allowHTTP = true
	s.hostOS, s.hostArch = "linux", "x64"
	if err := s.ensureEmulator(ctx, nil); err == nil || !strings.Contains(err.Error(), "accept_android_sdk_license") {
		t.Fatalf("download without license acceptance: %v", err)
	}
	if len(hits) != 0 {
		t.Fatal("contacted the repository without license acceptance", hits)
	}

	s.accept = true
	var licenses []string
	s.logLicenses = func(pkg, l string) { licenses = append(licenses, pkg+":"+l) }
	if err := s.ensureEmulator(ctx, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(s.emulatorBin()); err != nil || fi.Mode().Perm()&0o100 == 0 {
		t.Fatal("emulator binary missing or not executable", err)
	}
	if l, err := os.Readlink(filepath.Join(root, "emulator", "lib64", "libfoo.so")); err != nil || l != "libfoo.so.1" {
		t.Fatal("symlink", l, err)
	}
	img, _ := parseSysImage("system-images;android-35;google_apis_playstore;x86_64")
	if err := s.ensureSysImage(ctx, img, nil); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(root, img.Dir(), "system.img")); err != nil || string(b) != "img" {
		t.Fatal(string(b), err)
	}
	if len(licenses) != 2 || licenses[0] != "emulator:android-sdk-license" {
		t.Fatal(licenses)
	}
	// Installed packages are not fetched again.
	n := len(hits)
	if err := s.ensureEmulator(ctx, nil); err != nil || s.ensureSysImage(ctx, img, nil) != nil || len(hits) != n {
		t.Fatal("reinstalled", hits)
	}
	if entries, _ := filepath.Glob(filepath.Join(root, ".install-*")); len(entries) != 0 {
		t.Fatal("leftovers", entries)
	}
}

func TestSDKChecksumMismatch(t *testing.T) {
	z := makeZip(t, []zipEntry{{"emulator/emulator", "x", 0o755}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".xml") {
			fmt.Fprintf(w, testManifest, len(z), strings.Repeat("0", 40))
			return
		}
		w.Write(z)
	}))
	defer srv.Close()
	s := newSDK(t.TempDir(), srv.URL, true)
	s.allowHTTP = true
	s.hostOS, s.hostArch = "linux", "x64"
	if err := s.ensureEmulator(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "sha1") {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.emulatorBin()); err == nil {
		t.Fatal("installed despite checksum mismatch")
	}
}

func TestUnzipRejectsEscapes(t *testing.T) {
	for name, entries := range map[string][]zipEntry{
		"traversal": {{"../evil", "x", 0o644}},
		"symlink":   {{"a/link", "../../etc/passwd", os.ModeSymlink | 0o777}},
		"abs link":  {{"a/link", "/etc/passwd", os.ModeSymlink | 0o777}},
	} {
		dir := t.TempDir()
		zp := filepath.Join(dir, "x.zip")
		os.WriteFile(zp, makeZip(t, entries), 0o644)
		if err := unzip(zp, filepath.Join(dir, "out")); err == nil {
			t.Error(name, "accepted")
		}
	}
}

func xmlDecode(s string, m *sdkManifest) error { return xml.NewDecoder(strings.NewReader(s)).Decode(m) }

// A chain of symlinks that are each harmless lexically but together lead out
// of the target directory: d1/l1 -> .. (the root), l2 -> d1/l1/../.. (the
// parent of the root), then l2/evil.txt would be written outside.
func TestUnzipRejectsSymlinkChain(t *testing.T) {
	dir := t.TempDir()
	zp := filepath.Join(dir, "x.zip")
	if err := os.WriteFile(zp, makeZip(t, []zipEntry{
		{"d1/", "", os.ModeDir | 0o755},
		{"d1/l1", "..", os.ModeSymlink | 0o777},
		{"l2", "d1/l1/../..", os.ModeSymlink | 0o777},
		{"l2/evil.txt", "pwned", 0o644},
	}), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "sub", "out")
	if err := unzip(zp, out); err == nil {
		t.Fatal("symlink chain accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "sub", "evil.txt")); err == nil {
		t.Fatal("file written outside the target directory")
	}
	if _, err := os.Stat(filepath.Join(dir, "evil.txt")); err == nil {
		t.Fatal("file written outside the target directory")
	}
}

func TestSDKRequiresHTTPSRepository(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()
	s := newSDK(t.TempDir(), srv.URL, true)
	err := s.ensureEmulator(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "not https") || hits != 0 {
		t.Fatalf("http repository accepted (hits %d): %v", hits, err)
	}
}
