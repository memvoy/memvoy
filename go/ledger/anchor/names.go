// Package anchor defines the objects the anchorer writes to write-once
// storage and verify reads back (design §7.6, §7.8; specs/m02-ledger-formats.md
// §4, §5): their names, the zstd segment encoding, and the .range sidecar
// that lets verify start from an anchored checkpoint instead of seq 0.
//
// Like package ledger it does no file or network I/O of its own: it builds
// and parses names and works on io.Reader, io.Writer and bytes.
package anchor

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/memvoy/memvoy/go/ledger"
)

// Object kinds under <install>/<tenant>/.
const (
	KindCheckpoint = "checkpoint" // checkpoints/<tree_size:20>.note
	KindRange      = "range"      // checkpoints/<tree_size:20>.range
	KindSegment    = "segment"    // segments/<first_seq:20>-<last_seq:20>.jsonl.zst
	KindKey        = "key"        // keys/<key_name>.pub
	// KindArchive is a cold ledger day (design §7.7):
	// ledger/<YYYY>/<MM>/<DD>.jsonl.zst. It lives in the archive bucket,
	// which is rewritable (redaction rewrites a day), not in the anchor
	// bucket: ParseName refuses it; use ParseArchiveName. Its encoding is a
	// segment's (SegmentWriter, SegmentReader) over the tenant's entries of
	// that UTC day; first and last come from its ledger.archive entry.
	KindArchive = "archive"
)

// ErrName means an object name or one of its parts is not in the §7.6 layout.
var ErrName = errors.New("anchor: invalid object name")

// Object is a parsed object name.
type Object struct {
	Install  string    // install ULID
	Tenant   string    // tenant UUID
	Kind     string    // one of the Kind constants
	TreeSize uint64    // checkpoint and range
	First    uint64    // segment: first seq
	Last     uint64    // segment: last seq (inclusive)
	KeyName  string    // key
	Day      time.Time // archive: the UTC day, at midnight
}

// prefix validates install and tenant with the same rule as the checkpoint
// origin line (ledger.Origin), so anchors and checkpoints name the same log.
func prefix(install, tenant string) (string, error) {
	if _, err := ledger.Origin(install, tenant); err != nil {
		return "", ErrName
	}
	return install + "/" + tenant + "/", nil
}

func pad(n uint64) string { return fmt.Sprintf("%020d", n) }

// CheckpointName returns <install>/<tenant>/checkpoints/<tree_size:20>.note.
// Zero padding to 20 digits (any uint64) makes listing order numeric order.
func CheckpointName(install, tenant string, treeSize uint64) (string, error) {
	p, err := prefix(install, tenant)
	if err != nil {
		return "", err
	}
	return p + "checkpoints/" + pad(treeSize) + ".note", nil
}

// RangeName returns the .range sidecar next to a checkpoint.
func RangeName(install, tenant string, treeSize uint64) (string, error) {
	p, err := prefix(install, tenant)
	if err != nil {
		return "", err
	}
	return p + "checkpoints/" + pad(treeSize) + ".range", nil
}

// SegmentName returns <install>/<tenant>/segments/<first:20>-<last:20>.jsonl.zst
// for the entries first..last inclusive. A segment holds the entries since
// the previous anchor, so last is the new checkpoint's tree_size - 1.
func SegmentName(install, tenant string, first, last uint64) (string, error) {
	p, err := prefix(install, tenant)
	if err != nil {
		return "", err
	}
	if first > last {
		return "", ErrName
	}
	return p + "segments/" + pad(first) + "-" + pad(last) + ".jsonl.zst", nil
}

// KeyName returns <install>/<tenant>/keys/<key_name>.pub.
func KeyName(install, tenant, keyName string) (string, error) {
	p, err := prefix(install, tenant)
	if err != nil {
		return "", err
	}
	if !ledger.ValidKeyName(keyName) {
		return "", ErrName
	}
	return p + "keys/" + keyName + ".pub", nil
}

// ArchiveName returns <install>/<tenant>/ledger/<YYYY>/<MM>/<DD>.jsonl.zst
// for the UTC day of day.
func ArchiveName(install, tenant string, day time.Time) (string, error) {
	p, err := prefix(install, tenant)
	if err != nil {
		return "", err
	}
	d := day.UTC()
	if d.Year() < 1 || d.Year() > 9999 {
		return "", ErrName
	}
	return p + "ledger/" + d.Format("2006/01/02") + ".jsonl.zst", nil
}

// ParseArchiveName parses an archive object name. Like ParseName it accepts
// only names ArchiveName produces.
func ParseArchiveName(name string) (Object, error) {
	parts := strings.Split(name, "/")
	if len(parts) != 6 || parts[2] != "ledger" || !strings.HasSuffix(parts[5], ".jsonl.zst") {
		return Object{}, ErrName
	}
	day, err := time.Parse("2006/01/02", strings.Join(parts[3:5], "/")+"/"+strings.TrimSuffix(parts[5], ".jsonl.zst"))
	if err != nil {
		return Object{}, ErrName
	}
	o := Object{Install: parts[0], Tenant: parts[1], Kind: KindArchive, Day: day}
	if again, err := o.Name(); err != nil || again != name {
		return Object{}, ErrName
	}
	return o, nil
}

// ParseName parses an anchor bucket object name. It accepts only names
// CheckpointName, RangeName, SegmentName and KeyName produce, so a name has
// exactly one spelling (no short padding, no extra path segments).
func ParseName(name string) (Object, error) {
	parts := strings.Split(name, "/")
	if len(parts) != 4 {
		return Object{}, ErrName
	}
	o := Object{Install: parts[0], Tenant: parts[1]}
	dir, file := parts[2], parts[3]
	var err error
	switch {
	case dir == "checkpoints" && strings.HasSuffix(file, ".note"):
		o.Kind = KindCheckpoint
		o.TreeSize, err = parsePadded(strings.TrimSuffix(file, ".note"))
	case dir == "checkpoints" && strings.HasSuffix(file, ".range"):
		o.Kind = KindRange
		o.TreeSize, err = parsePadded(strings.TrimSuffix(file, ".range"))
	case dir == "segments" && strings.HasSuffix(file, ".jsonl.zst"):
		o.Kind = KindSegment
		first, last, ok := strings.Cut(strings.TrimSuffix(file, ".jsonl.zst"), "-")
		if !ok {
			return Object{}, ErrName
		}
		var err2 error
		o.First, err = parsePadded(first)
		o.Last, err2 = parsePadded(last)
		err = errors.Join(err, err2)
	case dir == "keys" && strings.HasSuffix(file, ".pub"):
		o.Kind = KindKey
		o.KeyName = strings.TrimSuffix(file, ".pub")
	default:
		return Object{}, ErrName
	}
	if err != nil {
		return Object{}, ErrName
	}
	// Round trip: the canonical rendering must give back the same name.
	if again, err := o.Name(); err != nil || again != name {
		return Object{}, ErrName
	}
	return o, nil
}

// Name renders the object's name.
func (o Object) Name() (string, error) {
	switch o.Kind {
	case KindCheckpoint:
		return CheckpointName(o.Install, o.Tenant, o.TreeSize)
	case KindRange:
		return RangeName(o.Install, o.Tenant, o.TreeSize)
	case KindSegment:
		return SegmentName(o.Install, o.Tenant, o.First, o.Last)
	case KindKey:
		return KeyName(o.Install, o.Tenant, o.KeyName)
	case KindArchive:
		return ArchiveName(o.Install, o.Tenant, o.Day)
	}
	return "", ErrName
}

// ParseSegmentFile parses the last path element of a segment object,
// <first:20>-<last:20>.jsonl.zst, for segments copied to a local directory.
func ParseSegmentFile(base string) (first, last uint64, err error) {
	f, l, ok := strings.Cut(strings.TrimSuffix(base, ".jsonl.zst"), "-")
	if !ok || !strings.HasSuffix(base, ".jsonl.zst") {
		return 0, 0, ErrName
	}
	if first, err = parsePadded(f); err != nil {
		return 0, 0, ErrName
	}
	if last, err = parsePadded(l); err != nil || first > last {
		return 0, 0, ErrName
	}
	return first, last, nil
}

func parsePadded(s string) (uint64, error) {
	if len(s) != 20 || strings.Trim(s, "0123456789") != "" {
		return 0, ErrName
	}
	return strconv.ParseUint(s, 10, 64)
}
