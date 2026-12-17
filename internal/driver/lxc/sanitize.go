package lxc

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/bzip2"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
	"gopkg.in/yaml.v3"
)

// An Incus backup tarball carries the instance's configuration and devices
// (backup/index.yaml and backup/<type>/backup.yaml) and Incus creates the
// instance from them as they are: raw.lxc/raw.qemu, security.privileged,
// disk devices with host paths, volatile.idmap.* mapping the container to
// host root ... all of that would take effect at the next start. A backup
// from an artifact is not trusted, so the tarball is rewritten before
// Incus sees it: the YAML files are rebuilt from allowlists, everything else
// (the instance's file system or disk image) is passed through unchanged.

// safeSpec is what replaces the untrusted parts of the instance.
type safeSpec struct {
	Type     string                       // "container" | "virtual-machine"
	Profiles []string                     // profiles of the new instance
	Devices  map[string]map[string]string // devices of the new instance
	Pool     string
}

// importFacts are things learned from the untrusted configuration.
type importFacts struct {
	// PlainSeed: the instance had a NoCloud seed disk device (a plain cloud
	// image without Incus integration).
	PlainSeed bool
}

const (
	maxYAML       = 4 << 20
	maxMetaRecord = 1 << 20
	maxEntrySize  = 4 << 40 // 4 TiB, larger entries are no disk of ours
)

var (
	reUUID   = regexp.MustCompile(`^[0-9a-fA-F-]{8,64}$`)
	reIID    = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	reHex64  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reImgKey = regexp.MustCompile(`^image\.[a-z0-9_.]{1,64}$`)
	reArch   = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
	reName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
)

// safeConfigValue reports whether an instance config entry of an imported
// instance may be kept. Only keys describing the guest's own identity pass;
// everything about the host side (raw.*, security.*, limits, devices'
// volatile keys, idmaps, user keys ...) is set by the agent.
func safeConfigValue(k, v string) bool {
	if len(v) > 4096 && k != "cloud-init.user-data" {
		return false
	}
	switch {
	case reImgKey.MatchString(k):
		return !strings.ContainsAny(v, "\x00\r\n")
	case k == "volatile.base_image":
		return reHex64.MatchString(v)
	case k == "volatile.uuid", k == "volatile.uuid.generation":
		return reUUID.MatchString(v)
	case k == "volatile.cloud-init.instance-id":
		return reIID.MatchString(v)
	case k == "volatile.apply_template":
		return v == "create" || v == "copy" || v == "rename"
	case k == "security.secureboot":
		return v == "true" || v == "false"
	case k == "cloud-init.user-data":
		return len(v) <= 128<<10 && !strings.ContainsRune(v, 0)
	}
	return false
}

func stringMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func timeString(v any) (string, bool) {
	switch t := v.(type) {
	case time.Time:
		return t.UTC().Format(time.RFC3339Nano), true
	case string:
		if _, err := time.Parse(time.RFC3339Nano, t); err == nil {
			return t, true
		}
	}
	return "", false
}

// sanitizeInstance rebuilds an api.Instance (or snapshot) document.
func sanitizeInstance(in map[string]any, s safeSpec, facts *importFacts) (map[string]any, error) {
	if in == nil {
		return nil, errors.New("backup configuration has no instance")
	}
	if t, _ := in["type"].(string); t != s.Type {
		return nil, fmt.Errorf("the backup is a %q, the device a %q", t, s.Type)
	}
	name, _ := in["name"].(string)
	if !reName.MatchString(name) {
		return nil, fmt.Errorf("invalid instance name %q in the backup", name)
	}
	out := map[string]any{
		"name": name, "type": s.Type, "description": "", "ephemeral": false, "stateful": false,
		"profiles": s.Profiles, "devices": s.Devices,
	}
	if a, _ := in["architecture"].(string); reArch.MatchString(a) {
		out["architecture"] = a
	}
	for _, k := range []string{"created_at", "last_used_at"} {
		if t, ok := timeString(in[k]); ok {
			out[k] = t
		}
	}
	cfg := map[string]any{}
	for k, v := range stringMap(in["config"]) {
		if sv, ok := v.(string); ok && safeConfigValue(k, sv) {
			cfg[k] = sv
		}
	}
	out["config"] = cfg
	if _, ok := stringMap(in["devices"])[seedDevice]; ok {
		facts.PlainSeed = true
	}
	return out, nil
}

// sanitizeDoc rebuilds the "config" section of index.yaml (or the whole of
// a backup.yaml): instance, snapshots, pool, profiles and volume.
func sanitizeDoc(in map[string]any, s safeSpec, facts *importFacts) (map[string]any, error) {
	inst, err := sanitizeInstance(stringMap(in["container"]), s, facts)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"container": inst, "snapshots": []any{}}
	if p := stringMap(in["pool"]); p != nil {
		pool := map[string]any{"config": map[string]any{}, "name": s.Pool}
		if drv, _ := p["driver"].(string); reArch.MatchString(drv) {
			pool["driver"] = drv
		}
		out["pool"] = pool
	}
	if _, ok := in["profiles"]; ok {
		profs := []any{}
		for _, p := range s.Profiles {
			profs = append(profs, map[string]any{"name": p, "config": map[string]any{}, "devices": map[string]any{}})
		}
		out["profiles"] = profs
	}
	if v := stringMap(in["volume"]); v != nil {
		vol := map[string]any{"config": map[string]any{}, "name": inst["name"], "type": s.Type}
		if ct, _ := v["content_type"].(string); ct == "block" || ct == "filesystem" {
			vol["content_type"] = ct
		}
		if t, ok := timeString(v["created_at"]); ok {
			vol["created_at"] = t
		}
		vc := map[string]any{}
		for k, val := range stringMap(v["config"]) {
			sv, _ := val.(string)
			switch {
			case k == "volatile.uuid" && reUUID.MatchString(sv):
				vc[k] = sv
			case k == "block.filesystem" && (sv == "ext4" || sv == "xfs" || sv == "btrfs"):
				vc[k] = sv
			}
		}
		vol["config"] = vc
		out["volume"] = vol
	}
	return out, nil
}

func marshalYAML(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), enc.Close()
}

// sanitizeIndex rewrites backup/index.yaml.
func sanitizeIndex(raw []byte, s safeSpec, facts *importFacts) ([]byte, error) {
	var in map[string]any
	if err := yaml.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("backup/index.yaml: %w", err)
	}
	doc, err := sanitizeDoc(stringMap(in["config"]), s, facts)
	if err != nil {
		return nil, fmt.Errorf("backup/index.yaml: %w", err)
	}
	if t, _ := in["type"].(string); t != s.Type {
		return nil, fmt.Errorf("backup/index.yaml: the backup is a %q, the device a %q", t, s.Type)
	}
	name, _ := doc["container"].(map[string]any)["name"].(string)
	out := map[string]any{
		"name": name, "backend": "", "pool": s.Pool, "optimized": false, "optimized_header": false,
		"type": s.Type, "snapshots": []any{}, "config": doc,
	}
	if b, _ := in["backend"].(string); reArch.MatchString(b) {
		out["backend"] = b
	}
	return marshalYAML(out)
}

// sanitizeBackupYAML rewrites backup/<type>/backup.yaml.
func sanitizeBackupYAML(raw []byte, s safeSpec, facts *importFacts) ([]byte, error) {
	var in map[string]any
	if err := yaml.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("backup.yaml: %w", err)
	}
	doc, err := sanitizeDoc(in, s, facts)
	if err != nil {
		return nil, fmt.Errorf("backup.yaml: %w", err)
	}
	return marshalYAML(doc)
}

// ------------------------------------------------------------ tar rewrite

// decompressor wraps r according to its magic bytes. Incus accepts gzip,
// bzip2, xz and zstd (and plain tar).
func decompressor(br *bufio.Reader) (io.Reader, func(), error) {
	magic, _ := br.Peek(6)
	switch {
	case len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b:
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, nil, err
		}
		return zr, func() { _ = zr.Close() }, nil
	case len(magic) >= 3 && string(magic[:3]) == "BZh":
		return bzip2.NewReader(br), func() {}, nil
	case len(magic) >= 6 && bytes.Equal(magic, []byte{0xfd, '7', 'z', 'X', 'Z', 0}):
		xr, err := xz.NewReader(br)
		return xr, func() {}, err
	case len(magic) >= 4 && bytes.Equal(magic[:4], []byte{0x28, 0xb5, 0x2f, 0xfd}):
		zr, err := zstd.NewReader(br, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(64<<20), zstd.WithDecoderLowmem(true))
		if err != nil {
			return nil, nil, err
		}
		return zr, zr.Close, nil
	}
	return br, func() {}, nil
}

// SanitizeBackup copies the Incus backup tarball in to out (gzip
// compressed) with its configuration files rebuilt from allowlists.
func sanitizeBackup(in io.Reader, out io.Writer, s safeSpec) (*importFacts, error) {
	r, done, err := decompressor(bufio.NewReaderSize(in, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("backup tarball: %w", err)
	}
	defer done()
	zw, err := gzip.NewWriterLevel(out, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	facts := &importFacts{}
	if err := rewriteTar(bufio.NewReaderSize(r, 1<<20), zw, s, facts); err != nil {
		return nil, err
	}
	return facts, zw.Close()
}

var reBackupYAML = regexp.MustCompile(`^backup/(container|virtual-machine)/backup\.yaml$`)

// rewriteTar passes a tar stream through block by block (so that even huge
// disk images and unusual tar flavours are copied byte for byte) and
// replaces the configuration files.
func rewriteTar(r *bufio.Reader, out io.Writer, s safeSpec, facts *importFacts) error {
	var (
		pending  []byte // raw extended headers waiting for their entry
		paxPath  string
		paxLink  string
		paxSize  int64 = -1
		longName string
		longLink string
		seenIdx  bool
		seenYAML = map[string]bool{}
		blk      [512]byte
	)
	for {
		if _, err := io.ReadFull(r, blk[:]); err != nil {
			if err == io.EOF {
				break
			}
			return fmt.Errorf("backup tarball: %w", err)
		}
		if allZero(blk[:]) {
			break // end of archive; anything after it is dropped
		}
		if !checksumOK(blk[:]) {
			return errors.New("backup tarball: invalid tar header")
		}
		size, err := parseNumeric(blk[124:136])
		if err != nil {
			return fmt.Errorf("backup tarball: %w", err)
		}
		typ := blk[156]
		hdr := append([]byte(nil), blk[:]...)
		switch typ {
		case 'x', 'L', 'K':
			if size < 0 || size > maxMetaRecord {
				return errors.New("backup tarball: oversized extended header")
			}
			padded := (size + 511) &^ 511
			data := make([]byte, padded)
			if _, err := io.ReadFull(r, data); err != nil {
				return fmt.Errorf("backup tarball: %w", err)
			}
			switch typ {
			case 'x':
				recs, err := parsePAX(data[:size])
				if err != nil {
					return err
				}
				for k, v := range recs {
					switch {
					case k == "path":
						paxPath = v
					case k == "linkpath":
						paxLink = v
					case k == "size":
						n, err := strconv.ParseInt(v, 10, 64)
						if err != nil || n < 0 {
							return errors.New("backup tarball: invalid size record")
						}
						paxSize = n
					case strings.HasPrefix(k, "GNU.sparse."):
						return errors.New("backup tarball: sparse entries are not supported")
					}
				}
			case 'L':
				longName = strings.TrimRight(string(data[:size]), "\x00")
			case 'K':
				longLink = strings.TrimRight(string(data[:size]), "\x00")
			}
			pending = append(append(pending, hdr...), data...)
			continue
		case 'g', 'S', '3', '4', 'D', 'M', 'V', 'N':
			return fmt.Errorf("backup tarball: unsupported entry type %q", typ)
		}

		// A real entry.
		name := tarName(blk[:])
		if longName != "" {
			name = longName
		}
		if paxPath != "" {
			name = paxPath
		}
		if paxSize >= 0 {
			size = paxSize
		}
		link := strings.TrimRight(string(blk[157:257]), "\x00")
		if longLink != "" {
			link = longLink
		}
		if paxLink != "" {
			link = paxLink
		}
		meta := pending
		pending, paxPath, paxLink, longName, longLink, paxSize = nil, "", "", "", "", -1
		clean := path.Clean(strings.TrimSuffix(name, "/"))
		if clean != strings.TrimSuffix(name, "/") || strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") ||
			(clean != "backup" && !strings.HasPrefix(clean, "backup/")) {
			return fmt.Errorf("backup tarball: unexpected path %q", name)
		}
		if typ == '1' { // hard link: must stay inside the archive
			if c := path.Clean(link); link == "" || c != link || !strings.HasPrefix(c, "backup/") {
				return fmt.Errorf("backup tarball: hard link %q leaves the archive", name)
			}
		}
		if size < 0 || size > maxEntrySize {
			return fmt.Errorf("backup tarball: entry %q too large", name)
		}
		padded := (size + 511) &^ 511
		isIndex := clean == "backup/index.yaml"
		if (isIndex || reBackupYAML.MatchString(clean)) && (typ == '0' || typ == 0) {
			if size > maxYAML {
				return fmt.Errorf("backup tarball: %s too large", clean)
			}
			data := make([]byte, padded)
			if _, err := io.ReadFull(r, data); err != nil {
				return fmt.Errorf("backup tarball: %w", err)
			}
			if seenYAML[clean] {
				continue // duplicate: only the first one counts
			}
			seenYAML[clean] = true
			var nb []byte
			var err error
			mode := int64(0o400)
			if isIndex {
				seenIdx = true
				mode = 0o644
				nb, err = sanitizeIndex(data[:size], s, facts)
			} else {
				nb, err = sanitizeBackupYAML(data[:size], s, facts)
			}
			if err != nil {
				return err
			}
			tw := tar.NewWriter(out)
			if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: clean, Mode: mode, Size: int64(len(nb)), ModTime: time.Now().Truncate(time.Second), Format: tar.FormatUSTAR}); err != nil {
				return err
			}
			if _, err := tw.Write(nb); err != nil {
				return err
			}
			if err := tw.Flush(); err != nil {
				return err
			}
			continue
		}
		if isIndex {
			return errors.New("backup tarball: backup/index.yaml is not a regular file")
		}
		if _, err := out.Write(meta); err != nil {
			return err
		}
		if _, err := out.Write(hdr); err != nil {
			return err
		}
		if typ != '0' && typ != 0 && typ != '7' {
			padded = 0 // links, directories, symlinks carry no data
		}
		if _, err := io.CopyN(out, r, padded); err != nil {
			return fmt.Errorf("backup tarball: %w", err)
		}
	}
	if !seenIdx {
		return errors.New("backup tarball: no backup/index.yaml (not an Incus backup)")
	}
	_, err := out.Write(make([]byte, 1024))
	return err
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func checksumOK(h []byte) bool {
	want, err := strconv.ParseUint(strings.Trim(string(h[148:156]), "\x00 "), 8, 64)
	if err != nil {
		return false
	}
	var sum uint64
	for i, c := range h {
		if i >= 148 && i < 156 {
			c = ' '
		}
		sum += uint64(c)
	}
	return sum == want
}

// parseNumeric reads an octal or base-256 tar number.
func parseNumeric(b []byte) (int64, error) {
	if len(b) > 0 && b[0]&0x80 != 0 {
		if b[0]&0x40 != 0 { // negative
			return 0, errors.New("negative size")
		}
		var n int64
		for i, c := range b {
			if i == 0 {
				c &= 0x7f
			}
			if n > (1<<55)-1 {
				return 0, errors.New("size too large")
			}
			n = n<<8 | int64(c)
		}
		return n, nil
	}
	s := strings.Trim(string(b), "\x00 ")
	if s == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(s, 8, 64)
	if err != nil || n < 0 {
		return 0, errors.New("invalid size field")
	}
	return n, nil
}

// tarName is the name field of a ustar/GNU header.
func tarName(h []byte) string {
	n := strings.TrimRight(string(h[0:100]), "\x00")
	if string(h[257:263]) == "ustar\x00" {
		if p := strings.TrimRight(string(h[345:500]), "\x00"); p != "" {
			return p + "/" + n
		}
	}
	return n
}

// parsePAX parses PAX records ("<len> <key>=<value>\n").
func parsePAX(b []byte) (map[string]string, error) {
	recs := map[string]string{}
	for len(b) > 0 {
		sp := bytes.IndexByte(b, ' ')
		if sp < 1 {
			return nil, errors.New("backup tarball: invalid pax header")
		}
		n, err := strconv.Atoi(string(b[:sp]))
		if err != nil || n <= sp+1 || n > len(b) {
			return nil, errors.New("backup tarball: invalid pax header")
		}
		rec := b[sp+1 : n]
		b = b[n:]
		if len(rec) == 0 || rec[len(rec)-1] != '\n' {
			return nil, errors.New("backup tarball: invalid pax header")
		}
		k, v, ok := strings.Cut(string(rec[:len(rec)-1]), "=")
		if !ok {
			return nil, errors.New("backup tarball: invalid pax header")
		}
		recs[k] = v
	}
	return recs, nil
}
