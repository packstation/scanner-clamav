package clamav

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/packstation/scanner-clamav/internal/scanner"
)

const testTime = 5 * time.Minute // normally it takes a few seconds

// The last rules in files/packstation.ldb and files/packstation.yar. If a file is not complete, its last rule is missing.
// Check has a file for each, so a new last rule needs another one.
const (
	lastSignature = notScanned + "Virtual-Disk"
	lastRule      = notScannedRule + "LZMA"
)

var (
	largeSize int64 = MaxFile   // 64 random bytes come on top
	farSize   int64 = 101 << 20 // more than the default of PCREMaxFileSize
)

// Check scans small files whose results are known. It fails if the daemon does not scan, does not report what it cannot
// open, or does not have all of our rules.
func (e *Engine) Check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, testTime)
	defer cancel()
	r, err := e.Scan(ctx, bytes.NewReader(testVirus()), 0)
	if err != nil {
		return fmt.Errorf("test virus: %w", err)
	}
	if r.Verdict != scanner.Malicious {
		return fmt.Errorf("ClamAV does not find the test virus (%s): check its signatures", r.Verdict)
	}

	// These files have random content. ClamAV remembers clean files, also from before a change of its settings.
	r, err = e.scanZip(ctx, func(z *zip.Writer) error {
		w, err := z.CreateHeader(&zip.FileHeader{Name: "encrypted", Flags: 1}) // marked as encrypted, which is enough
		if err != nil {
			return err
		}
		_, err = io.CopyN(w, rand.Reader, 64)
		return err
	})
	if err != nil {
		return fmt.Errorf("test with an encrypted file: %w", err)
	}
	if r.Verdict != scanner.Unknown || !has(r.Findings, encrypted) {
		return fmt.Errorf("ClamAV does not report encrypted files (%s): set AlertEncrypted to yes", r.Verdict)
	}

	r, err = e.scanZip(ctx, func(z *zip.Writer) error {
		w, err := z.CreateRaw(&zip.FileHeader{Name: "lzma", Method: 14, CompressedSize64: 64, UncompressedSize64: 64})
		if err != nil {
			return err
		}
		_, err = io.CopyN(w, rand.Reader, 64)
		return err
	})
	if err != nil {
		return fmt.Errorf("test with an archive that ClamAV cannot open: %w", err)
	}
	if r.Verdict != scanner.Unknown || !has(r.Findings, notScanned) {
		return fmt.Errorf("ClamAV does not report archives that it cannot open (%s): copy packstation.ldb to its signatures and restart it", r.Verdict)
	}

	// It begins like a tar, and a ZIP follows.
	r, err = e.scanZipAfter(ctx, slices.Concat(make([]byte, 257), []byte("ustar\x00")), func(z *zip.Writer) error {
		w, err := z.Create("streamed") // the size follows after the content
		if err != nil {
			return err
		}
		_, err = io.CopyN(w, rand.Reader, 64)
		return err
	})
	if err != nil {
		return fmt.Errorf("test with an archive behind other data: %w", err)
	}
	if r.Verdict != scanner.Unknown || !has(r.Findings, notScannedRule) {
		return fmt.Errorf("ClamAV does not report archives behind other data (%s): copy packstation.yar to its signatures and restart it", r.Verdict)
	}

	random := make([]byte, 64)
	_, _ = rand.Read(random)
	for _, last := range []struct{ start, finding, file string }{
		{"conectix", lastSignature, "packstation.ldb"},                                            // a virtual disk
		{"\x5e\x00\x00\x80\x00\xff\xff\xff\xff\xff\xff\xff\xff\x00", lastRule, "packstation.yar"}, // LZMA with settings that no signature in packstation.ldb has
	} {
		r, err = e.Scan(ctx, io.MultiReader(strings.NewReader(last.start), bytes.NewReader(random)), 0)
		if err != nil {
			return fmt.Errorf("test of the last rule in %s: %w", last.file, err)
		}
		if r.Verdict != scanner.Unknown || !has(r.Findings, last.finding) {
			return fmt.Errorf("ClamAV does not have all rules of %s (%s): copy it to its signatures again and restart it", last.file, r.Verdict)
		}
	}
	return nil
}

// Test is Check with two large files: it also fails if the settings of the daemon would make it call a file clean that it has
// not seen completely.
func (e *Engine) Test(ctx context.Context) error {
	if err := e.Check(ctx); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, testTime)
	defer cancel()
	var far bytes.Buffer
	z := zip.NewWriter(&far)
	virus := testVirus()
	w, err := z.CreateRaw(&zip.FileHeader{Name: rand.Text(), CRC32: crc32.ChecksumIEEE(virus), CompressedSize64: uint64(len(virus)), UncompressedSize64: uint64(len(virus))})
	if err == nil {
		_, err = w.Write(virus)
	}
	if err = errors.Join(err, z.Close()); err != nil {
		return err
	}
	r, err := e.Scan(ctx, io.MultiReader(io.LimitReader(zeros{}, farSize), &far), 0)
	if err != nil {
		return fmt.Errorf("test with a virus at the end of a large file: %w", err)
	}
	if r.Verdict != scanner.Malicious {
		return fmt.Errorf("ClamAV does not find a virus at the end of a large file (%s): set PCREMaxFileSize to 2047M", r.Verdict)
	}

	r, err = e.scanZip(ctx, func(z *zip.Writer) error { // about 2 MB
		z.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) { return flate.NewWriter(w, flate.BestSpeed) })
		w, err := z.Create("large")
		if err != nil {
			return err
		}
		if _, err := io.CopyN(w, rand.Reader, 64); err != nil {
			return err
		}
		_, err = io.CopyN(w, zeros{}, largeSize)
		return err
	})
	if err != nil {
		return fmt.Errorf("test with a large file in an archive: %w", err)
	}
	if r.Verdict != scanner.Unknown || !slices.Contains(r.Gaps, tooLarge) {
		return fmt.Errorf("ClamAV does not report files that are too large (%s): set AlertExceedsMax to yes, and StreamMaxLength, MaxFileSize and MaxScanSize to 2047M", r.Verdict)
	}
	return nil
}

// scanZip sends an archive while it is written.
func (e *Engine) scanZip(ctx context.Context, fill func(*zip.Writer) error) (scanner.Result, error) {
	return e.scanZipAfter(ctx, nil, fill)
}

// scanZipAfter puts other data in front of the archive.
func (e *Engine) scanZipAfter(ctx context.Context, data []byte, fill func(*zip.Writer) error) (scanner.Result, error) {
	r, w := io.Pipe()
	defer r.Close() //nolint:errcheck // ends the writer if the scan has ended first
	go func() {
		z := zip.NewWriter(w)
		_ = w.CloseWithError(errors.Join(fill(z), z.Close()))
	}()
	return e.Scan(ctx, io.MultiReader(bytes.NewReader(data), r), 0)
}

func has(findings []string, prefix string) bool {
	return slices.ContainsFunc(findings, func(name string) bool { return strings.HasPrefix(name, prefix) })
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// testVirus returns the EICAR test file. It is backwards here, so that virus scanners leave this program alone.
func testVirus() []byte {
	b := []byte(`*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\4[PA@%P!O5X`)
	slices.Reverse(b)
	return b
}
