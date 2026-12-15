package anchor

import (
	"bufio"
	"errors"
	"io"

	"github.com/klauspost/compress/zstd"
	"github.com/memvoy/memvoy/go/ledger"
)

// MaxLineBytes bounds one segment line, as for exports: payloads are at
// most 64 KiB (PC-13), so 4 MiB leaves ample room while bounding memory.
const MaxLineBytes = 4 << 20

// maxDecoderMemory bounds the zstd window a segment may ask for; the
// writer's default level uses far less.
const maxDecoderMemory = 64 << 20

// Segment failures.
var (
	// ErrSegment: the segment is not valid zstd, a line is not a canonical
	// export line, or a line does not end in '\n'.
	ErrSegment = errors.New("anchor: malformed segment")
	// ErrSegmentRange: the seqs are not exactly first..last in order.
	ErrSegmentRange = errors.New("anchor: segment seqs do not match its name")
)

// SegmentWriter writes a segment: zstd of one ledger.MarshalExportLine line
// per entry, each ending in '\n', with seqs consecutive. Close finishes the
// zstd stream; it does not close the underlying writer.
type SegmentWriter struct {
	z     *zstd.Encoder
	n     uint64
	first uint64
	next  uint64
	buf   []byte
}

// NewSegmentWriter starts a segment on w.
func NewSegmentWriter(w io.Writer) (*SegmentWriter, error) {
	z, err := zstd.NewWriter(w, zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, err
	}
	return &SegmentWriter{z: z}, nil
}

// Write appends one entry. Its seq must follow the previous entry's.
func (s *SegmentWriter) Write(l ledger.ExportLine) error {
	if s.n > 0 && l.Entry.Seq != s.next {
		return ErrSegmentRange
	}
	line, err := ledger.MarshalExportLine(l)
	if err != nil {
		return err
	}
	if len(line)+1 > MaxLineBytes {
		return ErrSegment
	}
	s.buf = append(append(s.buf[:0], line...), '\n')
	if _, err := s.z.Write(s.buf); err != nil {
		return err
	}
	if s.n == 0 {
		s.first = l.Entry.Seq
	}
	s.n++
	s.next = l.Entry.Seq + 1
	return nil
}

// Range returns the first and last seq written, for SegmentName. ok is
// false while the segment is empty; an empty segment is never anchored.
func (s *SegmentWriter) Range() (first, last uint64, ok bool) {
	return s.first, s.next - 1, s.n > 0
}

// Close flushes and ends the zstd stream.
func (s *SegmentWriter) Close() error { return s.z.Close() }

// SegmentReader reads a segment named first..last back. Every line must be
// the canonical export line for its entry (ledger.UnmarshalExportLine), end
// in '\n', and carry the next seq; Next returns io.EOF only after last.
// It checks layout, not the chain: verify links and hashes the entries.
type SegmentReader struct {
	z      *zstd.Decoder
	br     *bufio.Reader
	next   uint64
	last   uint64
	done   bool
	failed error
}

// NewSegmentReader starts reading the segment for first..last from r. Call
// Close when done to release the decoder.
func NewSegmentReader(r io.Reader, first, last uint64) (*SegmentReader, error) {
	if first > last {
		return nil, ErrSegmentRange
	}
	z, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(maxDecoderMemory))
	if err != nil {
		return nil, ErrSegment
	}
	return &SegmentReader{z: z, br: bufio.NewReaderSize(z, 64<<10), next: first, last: last}, nil
}

// Next returns the next entry, or io.EOF after the entry at last.
func (s *SegmentReader) Next() (ledger.ExportLine, error) {
	if s.failed != nil {
		return ledger.ExportLine{}, s.failed
	}
	l, err := s.next1()
	if err != nil && !errors.Is(err, io.EOF) {
		s.failed = err
	}
	return l, err
}

func (s *SegmentReader) next1() (ledger.ExportLine, error) {
	line, err := s.readLine()
	if s.done {
		switch {
		case errors.Is(err, io.EOF):
			return ledger.ExportLine{}, io.EOF
		case err != nil:
			return ledger.ExportLine{}, ErrSegment
		default:
			return ledger.ExportLine{}, ErrSegmentRange // entries after last
		}
	}
	switch {
	case errors.Is(err, io.EOF):
		return ledger.ExportLine{}, ErrSegmentRange // ends before last
	case err != nil:
		return ledger.ExportLine{}, ErrSegment
	}
	l, err := ledger.UnmarshalExportLine(line)
	if err != nil {
		return ledger.ExportLine{}, errors.Join(ErrSegment, err)
	}
	if l.Entry.Seq != s.next {
		return ledger.ExportLine{}, ErrSegmentRange
	}
	if s.next == s.last {
		s.done = true
	} else {
		s.next++
	}
	return l, nil
}

// readLine returns one '\n'-terminated line without the '\n'. A stream
// that ends mid-line is malformed (a truncated upload), not a short line.
func (s *SegmentReader) readLine() ([]byte, error) {
	var buf []byte
	for {
		chunk, err := s.br.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > MaxLineBytes {
			return nil, ErrSegment
		}
		switch {
		case err == nil:
			return buf[:len(buf)-1], nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(buf) == 0:
			return nil, io.EOF
		case errors.Is(err, io.EOF):
			return nil, ErrSegment
		default:
			return nil, err
		}
	}
}

// Close releases the decoder.
func (s *SegmentReader) Close() { s.z.Close() }
