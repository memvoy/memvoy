package verify

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/memvoy/memvoy/go/ledger"
	"github.com/memvoy/memvoy/go/ledger/anchor"
)

// Source yields ledger entries in seq order. Next returns io.EOF after the
// last entry. A Source that holds resources also implements io.Closer; Run
// closes it. Export files and anchor segments are provided here; the
// database source lives in memvoy-platform.
type Source interface {
	Next(ctx context.Context) (ledger.ExportLine, error)
}

// ExportSource reads a ledger export: one canonical line per entry.
func ExportSource(r io.Reader) Source {
	return &exportSource{br: bufio.NewReaderSize(r, 64<<10)}
}

type exportSource struct {
	br   *bufio.Reader
	line uint64
}

func (s *exportSource) Next(context.Context) (ledger.ExportLine, error) {
	seq := s.line
	line, err := readLine(s.br)
	if errors.Is(err, io.EOF) {
		return ledger.ExportLine{}, io.EOF
	}
	if err != nil {
		if errors.Is(err, errLineTooLong) {
			return ledger.ExportLine{}, &Failure{Code: CodeUnreadableLine, Seq: seq, Msg: "line too long"}
		}
		return ledger.ExportLine{}, fmt.Errorf("verify read: %w", err)
	}
	s.line++
	l, err := ledger.UnmarshalExportLine(line)
	if err != nil {
		return ledger.ExportLine{}, &Failure{Code: CodeUnreadableLine, Seq: seq,
			Msg: "unreadable export line (" + strings.TrimPrefix(err.Error(), "ledger: ") + ")"}
	}
	return l, nil
}

// Segment is one anchored segment object (anchor.SegmentName) holding the
// entries First..Last. Open returns its bytes; Run never opens files itself.
type Segment struct {
	First, Last uint64
	Open        func(ctx context.Context) (io.ReadCloser, error)
}

// Segments reads anchored segments in order. They must be contiguous: each
// starts right after the previous one ends.
func Segments(segs []Segment) Source {
	return &segmentSource{segs: segs}
}

type segmentSource struct {
	segs []Segment
	i    int
	rc   io.ReadCloser
	r    *anchor.SegmentReader
	next uint64 // seq expected next, for failure messages
}

func (s *segmentSource) Next(ctx context.Context) (ledger.ExportLine, error) {
	for {
		if s.r == nil {
			if s.i == len(s.segs) {
				return ledger.ExportLine{}, io.EOF
			}
			seg := s.segs[s.i]
			if s.i > 0 && seg.First != s.segs[s.i-1].Last+1 {
				return ledger.ExportLine{}, &Failure{Code: CodeMissingEntry, Seq: s.segs[s.i-1].Last + 1,
					Msg: "missing or extra entry (anchor segments are not contiguous)"}
			}
			s.next = seg.First
			rc, err := seg.Open(ctx)
			if err != nil {
				return ledger.ExportLine{}, fmt.Errorf("verify open segment: %w", err)
			}
			r, err := anchor.NewSegmentReader(rc, seg.First, seg.Last)
			if err != nil {
				_ = rc.Close() // already failing
				return ledger.ExportLine{}, &Failure{Code: CodeUnreadableLine, Seq: seg.First, Msg: "unreadable anchor segment"}
			}
			s.rc, s.r = rc, r
		}
		l, err := s.r.Next()
		switch {
		case err == nil:
			s.next = l.Entry.Seq + 1
			return l, nil
		case errors.Is(err, io.EOF):
			if cerr := s.close(); cerr != nil {
				return ledger.ExportLine{}, fmt.Errorf("verify close segment: %w", cerr)
			}
			s.i++
		case errors.Is(err, anchor.ErrSegmentRange):
			return ledger.ExportLine{}, &Failure{Code: CodeMissingEntry, Seq: s.next,
				Msg: "missing or extra entry (segment seqs do not match its name)"}
		case errors.Is(err, anchor.ErrSegment), errors.Is(err, ledger.ErrLineMalformed),
			errors.Is(err, ledger.ErrLineNotCanonical), errors.Is(err, ledger.ErrLineRedaction):
			return ledger.ExportLine{}, &Failure{Code: CodeUnreadableLine, Seq: s.next, Msg: "unreadable anchor segment line"}
		default:
			return ledger.ExportLine{}, fmt.Errorf("verify read segment: %w", err)
		}
	}
}

func (s *segmentSource) close() error {
	if s.r == nil {
		return nil
	}
	s.r.Close()
	err := s.rc.Close()
	s.r, s.rc = nil, nil
	return err
}

// Close releases the open segment, if any.
func (s *segmentSource) Close() error { return s.close() }

var errLineTooLong = errors.New("verify: line too long")

// readLine returns one line without its trailing newline. A final line
// without a newline is accepted.
func readLine(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > MaxLineBytes {
			return nil, errLineTooLong
		}
		switch {
		case err == nil:
			return buf[:len(buf)-1], nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(buf) > 0:
			return buf, nil
		default:
			return nil, err
		}
	}
}
