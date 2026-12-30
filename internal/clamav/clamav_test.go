package clamav_test

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/packstation/scanner-clamav/internal/clamav"
	"github.com/packstation/scanner-clamav/internal/scanner"
	"github.com/packstation/scanner-clamav/internal/service"
)

// daemon answers one command after the other the way that reply says, and returns its address.
func daemon(t *testing.T, reply func(command string, conn net.Conn, r *bufio.Reader)) *clamav.Engine {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close() //nolint:errcheck // a test
				r := bufio.NewReader(conn)
				command, _ := r.ReadString(0)
				reply(strings.Trim(command, "z\x00"), conn, r)
			}()
		}
	}()
	return engine(t, "tcp://"+l.Addr().String())
}

func engine(t *testing.T, address string) *clamav.Engine {
	t.Helper()
	e, err := clamav.New(address)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// received reads a file the way the daemon does. ok is false if the connection ends before the file does.
func received(r io.Reader) (file []byte, ok bool) {
	for {
		var n uint32
		if binary.Read(r, binary.BigEndian, &n) != nil {
			return file, false
		}
		if n == 0 {
			return file, true
		}
		part := make([]byte, n)
		if _, err := io.ReadFull(r, part); err != nil {
			return file, false
		}
		file = append(file, part...)
	}
}

func answers(t *testing.T, text string) *clamav.Engine {
	t.Helper()
	return daemon(t, func(_ string, conn net.Conn, r *bufio.Reader) {
		if _, ok := received(r); ok {
			_, _ = io.WriteString(conn, text)
		}
	})
}

func TestNew(t *testing.T) {
	for _, a := range []string{"unix:///run/clamav/clamd.sock", "tcp://clamav:3310", "tcp://[::1]:3310"} {
		if _, err := clamav.New(a); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
	for _, a := range []string{"", "clamav:3310", "/run/clamd.sock", "unix://run/clamd.sock", "unix:///", "tcp://clamav", "tcp://:3310", "tcp://clamav:3310/x", "http://clamav:3310", "tcp://u:secret@clamav:3310", "tcp://clamav:3310?x=1", "tcp://%zz"} {
		if _, err := clamav.New(a); err == nil {
			t.Errorf("%q was accepted", a)
		} else if strings.Contains(err.Error(), "secret") {
			t.Errorf("the error shows the password: %v", err)
		}
	}
}

func TestVerdicts(t *testing.T) {
	for answer, want := range map[string]scanner.Result{
		"stream: OK\x00":                                                    {Verdict: "CLEAN"},
		"stream: Eicar-Test-Signature FOUND\x00":                            {Verdict: "MALICIOUS", Findings: []string{"Eicar-Test-Signature"}},
		"stream: Win.Heuristics.Encrypted.Zip FOUND\x00":                    {Verdict: "MALICIOUS", Findings: []string{"Win.Heuristics.Encrypted.Zip"}},
		"stream: Heuristics.Encrypted.Zip FOUND\x00":                        {Verdict: "UNKNOWN", Findings: []string{"Heuristics.Encrypted.Zip"}, Gaps: []string{"Encrypted content"}},
		"stream: Heuristics.Limits.Exceeded.MaxFiles FOUND\x00":             {Verdict: "UNKNOWN", Findings: []string{"Heuristics.Limits.Exceeded.MaxFiles"}, Gaps: []string{"Too many files in the archive"}},
		"stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND\x00":          {Verdict: "UNKNOWN", Findings: []string{"Heuristics.Limits.Exceeded.MaxScanSize"}, Gaps: []string{"Content above 2 GB"}},
		"stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND\x00":          {Verdict: "UNKNOWN", Findings: []string{"Heuristics.Limits.Exceeded.MaxFileSize"}, Gaps: []string{"Content above 2 GB"}},
		"stream: Heuristics.Limits.Exceeded.MaxRecursion FOUND\x00":         {Verdict: "UNKNOWN", Findings: []string{"Heuristics.Limits.Exceeded.MaxRecursion"}, Gaps: []string{"Archives nested too deeply"}},
		"stream: Heuristics.Limits.Exceeded.Other FOUND\x00":                {Verdict: "UNKNOWN", Findings: []string{"Heuristics.Limits.Exceeded.Other"}, Gaps: []string{"A part of the file"}},
		"stream: Heuristics.Limits.Exceeded.MaxScanTime FOUND\x00":          {}, // another attempt can work
		"stream: Heuristics.Packstation.NotScanned.7z.UNOFFICIAL FOUND\x00": {Verdict: "UNKNOWN", Findings: []string{"Heuristics.Packstation.NotScanned.7z.UNOFFICIAL"}, Gaps: []string{"An archive that ClamAV cannot open completely"}},
		"stream: YARA.Packstation_NotScanned_Zip.UNOFFICIAL FOUND\x00":      {Verdict: "UNKNOWN", Findings: []string{"YARA.Packstation_NotScanned_Zip.UNOFFICIAL"}, Gaps: []string{"An archive that ClamAV cannot open completely"}},
		"stream: YARA.Other.UNOFFICIAL FOUND\x00":                           {Verdict: "MALICIOUS", Findings: []string{"YARA.Other.UNOFFICIAL"}},
		"stream: Heuristics.Phishing.Email.SSL-Spoof FOUND\x00":             {Verdict: "SUSPICIOUS", Findings: []string{"Heuristics.Phishing.Email.SSL-Spoof"}},
		"stream: OK FOUND\x00":                                              {Verdict: "MALICIOUS", Findings: []string{"OK"}},
		"stream: OK":                                                        {}, // cut off
		"stream: OK\n\x00":                                                  {},
		"stream: ok\x00":                                                    {},
		"OK\x00":                                                            {},
		"stream:  FOUND\x00":                                                {},
		"stream: Eicar-Test-Signature\x00":                                  {},
		"INSTREAM size limit exceeded. ERROR\x00":                           {},
		"stream: Can't allocate memory ERROR\x00":                           {},
		"\x00": {},
		"":     {},
		"stream: " + strings.Repeat("a", 1<<20) + " FOUND\x00": {}, // longer than any name
	} {
		got, err := answers(t, answer).Scan(t.Context(), strings.NewReader("file"), 0)
		if want.Verdict != "" {
			want.Bytes = 4
		}
		if !reflect.DeepEqual(got, want) || (err == nil) != (want.Verdict != "") {
			t.Errorf("%.60q: %+v, %v", answer, got, err)
		}
	}
}

func TestErrorsForPeople(t *testing.T) {
	for answer, want := range map[string]error{
		"INSTREAM size limit exceeded. ERROR\x00":                  clamav.ErrStreamSize,
		"stream: Heuristics.Limits.Exceeded.MaxScanTime FOUND\x00": clamav.ErrScanTime,
	} {
		if _, err := answers(t, answer).Scan(t.Context(), strings.NewReader("file"), 0); !errors.Is(err, want) {
			t.Errorf("%q: %v", answer, err)
		}
	}
}

func TestTheDaemonGetsTheWholeFile(t *testing.T) {
	for _, size := range []int{0, 1, 64<<10 - 1, 64 << 10, 64<<10 + 1, 300_000} {
		want := bytes.Repeat([]byte("0123456"), size/7+1)[:size]
		got := make(chan []byte, 1)
		e := daemon(t, func(command string, conn net.Conn, r *bufio.Reader) {
			file, ok := received(r)
			if command == "INSTREAM" && ok {
				got <- file
				_, _ = io.WriteString(conn, "stream: OK\x00")
				_, _ = io.Copy(io.Discard, conn) // keeps the connection open
			}
		})
		if r, err := e.Scan(t.Context(), iotest.HalfReader(bytes.NewReader(want)), 0); err != nil || r.Verdict != scanner.Clean || r.Bytes != int64(size) {
			t.Fatalf("%d bytes: %+v, %v", size, r, err)
		}
		if file := <-got; !bytes.Equal(file, want) {
			t.Errorf("%d bytes: the daemon got %d", size, len(file))
		}
	}
}

func TestAFileThatEndsTooEarlyIsNeverClean(t *testing.T) {
	broken := errors.New("connection lost")
	complete := make(chan bool, 1)
	e := daemon(t, func(_ string, conn net.Conn, r *bufio.Reader) {
		_, ok := received(r)
		complete <- ok
		_, _ = io.WriteString(conn, "stream: OK\x00")
	})
	r, err := e.Scan(t.Context(), io.MultiReader(strings.NewReader("half"), iotest.ErrReader(broken)), 0)
	if in := (*scanner.InputError)(nil); !errors.As(err, &in) || !errors.Is(err, broken) || !reflect.DeepEqual(r, scanner.Result{}) {
		t.Errorf("%+v, %v", r, err)
	}
	if <-complete {
		t.Error("the daemon was told that the file is complete")
	}
}

// A daemon refuses a file that is too large before it has all of it.
func TestAnAnswerBeforeTheEnd(t *testing.T) {
	for answer, verdict := range map[string]string{"stream: Heuristics.Limits.Exceeded.MaxScanTime FOUND\x00": "", "stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND\x00": "UNKNOWN", "stream: OK\x00": "", "INSTREAM size limit exceeded. ERROR\x00": ""} {
		e := daemon(t, func(_ string, conn net.Conn, r *bufio.Reader) {
			_, _ = io.ReadFull(r, make([]byte, 100))
			_, _ = io.WriteString(conn, answer)
			_ = conn.(*net.TCPConn).CloseWrite()
			time.Sleep(50 * time.Millisecond) // the answer arrives, then the connection is reset
		})
		r, err := e.Scan(t.Context(), io.LimitReader(zeros{}, 200<<20), 0)
		// The reset can overtake the answer. Then there is an error, which is safe as well.
		if err == nil && (verdict == "" || r.Verdict != verdict) {
			t.Errorf("%q: %+v", answer, r)
		}
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestADaemonThatDoesNotAnswer(t *testing.T) {
	e := daemon(t, func(_ string, conn net.Conn, r *bufio.Reader) { _, _ = io.Copy(io.Discard, r) })
	tooLong := errors.New("the scan takes too long")
	ctx, cancel := context.WithTimeoutCause(t.Context(), 100*time.Millisecond, tooLong)
	defer cancel()
	start := time.Now()
	broken := (*scanner.ConnectionError)(nil)
	if r, err := e.Scan(ctx, strings.NewReader("file"), 0); !errors.Is(err, tooLong) || errors.As(err, &broken) || r.Verdict != "" {
		t.Errorf("%+v, %v", r, err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("it took %s", d)
	}
	if _, err := engine(t, "unix://"+filepath.Join(t.TempDir(), "none")).Scan(t.Context(), strings.NewReader(""), 0); !errors.As(err, &broken) {
		t.Errorf("without a daemon: %v", err)
	}
	for name, answer := range map[string]string{"nothing": "", "a part": "stream: O"} {
		if _, err := answers(t, answer).Scan(t.Context(), strings.NewReader("file"), 0); !errors.As(err, &broken) {
			t.Errorf("it has gone after %s: %v", name, err)
		}
	}
	// Only a daemon that has the whole file can have a problem with its content.
	for name, all := range map[string]bool{"after the file": true, "during the file": false} {
		e := daemon(t, func(_ string, conn net.Conn, r *bufio.Reader) {
			if all {
				_, _ = io.CopyN(io.Discard, r, 4+4+4) // the length, the file, and the end
			}
			_ = conn.Close()
		})
		file := io.Reader(strings.NewReader("file"))
		if !all {
			file = zeros{}
		}
		if _, err := e.Scan(t.Context(), file, 0); !errors.As(err, &broken) || broken.Sent != all {
			t.Errorf("it stops %s: %+v", name, broken)
		}
	}
	if _, err := engine(t, "unix://"+filepath.Join(t.TempDir(), "none")).Scan(t.Context(), strings.NewReader(""), 0); !errors.As(err, &broken) || broken.Sent {
		t.Errorf("nothing was sent: %+v", broken)
	}
	if _, err := answers(t, "stream: Can't allocate memory ERROR\x00").Scan(t.Context(), strings.NewReader("file"), 0); err == nil || errors.As(err, &broken) {
		t.Errorf("an answer is not a lost connection: %v", err)
	}
}

func TestVersion(t *testing.T) {
	version := func(answer string) (scanner.Version, error) {
		return daemon(t, func(command string, conn net.Conn, _ *bufio.Reader) {
			if command == "VERSION" {
				_, _ = io.WriteString(conn, answer)
			}
		}).Version(t.Context())
	}
	want := scanner.Version{Engine: "1.5.5", Signatures: "28210", SignatureTime: time.Date(2026, 12, 13, 6, 26, 32, 0, time.UTC)}
	if v, err := version("ClamAV 1.5.5/28210/Sun Dec 13 06:26:32 2026\x00"); err != nil || v != want {
		t.Errorf("%+v, %v", v, err)
	}
	if v, err := version("ClamAV 1.5.5/28210/Tue Dec  1 06:26:32 2026\x00"); err != nil || v.SignatureTime.Day() != 1 {
		t.Errorf("one digit: %+v, %v", v, err)
	}
	// The daemon says its local time.
	if _, err := version("ClamAV 1.5.5/28210/" + time.Now().UTC().Add(14*time.Hour).Format(time.ANSIC) + "\x00"); err != nil {
		t.Errorf("another time zone: %v", err)
	}
	for _, answer := range []string{"ClamAV 1.5.5\x00", "ClamAV 1.5.5/28210\x00", "ClamAV 1.5.5/28210/yesterday\x00", "ClamAV 1.5.5/28210/" + time.Now().UTC().Add(25*time.Hour).Format(time.ANSIC) + "\x00", "UNKNOWN COMMAND\x00", "x/1/Sun Dec 13 06:26:32 2026\x00", ""} {
		if v, err := version(answer); err == nil {
			t.Errorf("%q: %+v", answer, v)
		}
	}
}

func TestAFileAboveTheLimitIsNotSent(t *testing.T) {
	e := engine(t, "unix://"+filepath.Join(t.TempDir(), "none"))
	file := strings.NewReader("all of this is read")
	want := scanner.Result{Verdict: "UNKNOWN", Gaps: []string{"Content above 2 GB"}}
	if r, err := e.Scan(t.Context(), file, clamav.MaxFile+1); err != nil || !reflect.DeepEqual(r, want) || file.Len() != 0 {
		t.Errorf("%+v, %v, %d bytes left", r, err, file.Len())
	}
	broken := errors.New("connection lost")
	if r, err := e.Scan(t.Context(), iotest.ErrReader(broken), clamav.MaxFile+1); !errors.Is(err, broken) || !reflect.DeepEqual(r, scanner.Result{}) {
		t.Errorf("%+v, %v", r, err)
	}
	if _, err := e.Scan(t.Context(), file, clamav.MaxFile); err == nil {
		t.Error("a file at the limit was not sent")
	}
}

// smaller makes the files of the self-test smaller.
func smaller(t *testing.T, large, far int64) {
	t.Helper()
	l, f := *clamav.LargeSize, *clamav.FarSize
	*clamav.LargeSize, *clamav.FarSize = large, far
	t.Cleanup(func() { *clamav.LargeSize, *clamav.FarSize = l, f })
}

// Each wrong setting makes the daemon call one of the files clean.
func TestTest(t *testing.T) {
	if *clamav.LargeSize != clamav.MaxFile || *clamav.FarSize <= 100<<20 {
		t.Errorf("the large files have %d and %d bytes", *clamav.LargeSize, *clamav.FarSize)
	}
	smaller(t, 1<<20, 3<<20)
	const virus, enc, size = "Eicar-Test-Signature", "Heuristics.Encrypted.Zip", "Heuristics.Limits.Exceeded.MaxScanSize"
	const closed = "Heuristics.Packstation.NotScanned.Zip-Method.UNOFFICIAL"
	const behind = "YARA.Packstation_NotScanned_Zip.UNOFFICIAL"
	const disk, lzma = "Heuristics.Packstation.NotScanned.Virtual-Disk.UNOFFICIAL", "YARA.Packstation_NotScanned_LZMA.UNOFFICIAL"
	for name, tt := range map[string]struct {
		answers [8]string
		want    string // "": the daemon works
	}{
		"right":                       {[8]string{virus, enc, closed, behind, disk, lzma, virus, size}, ""},
		"other size limit":            {[8]string{virus, enc, closed, behind, disk, lzma, virus, "Heuristics.Limits.Exceeded.MaxFileSize"}, ""},
		"no signatures":               {[8]string{"", enc, closed, behind, disk, lzma, virus, size}, "does not find the test virus (CLEAN)"},
		"all is suspicious":           {[8]string{"Heuristics.X", enc, closed, behind, disk, lzma, virus, size}, "does not find the test virus (SUSPICIOUS)"},
		"no AlertEncrypted":           {[8]string{virus, "", closed, behind, disk, lzma, virus, size}, "set AlertEncrypted to yes"},
		"encrypted as a virus":        {[8]string{virus, virus, closed, behind, disk, lzma, virus, size}, "set AlertEncrypted to yes"},
		"encrypted as a limit":        {[8]string{virus, size, closed, behind, disk, lzma, virus, size}, "set AlertEncrypted to yes"},
		"no AlertExceedsMax":          {[8]string{virus, enc, closed, behind, disk, lzma, virus, ""}, "set AlertExceedsMax to yes, and StreamMaxLength, MaxFileSize and MaxScanSize to 2047M"},
		"large as another gap":        {[8]string{virus, enc, closed, behind, disk, lzma, virus, enc}, "set AlertExceedsMax to yes"},
		"MaxScanTime too short":       {[8]string{virus, enc, closed, behind, disk, lzma, virus, "Heuristics.Limits.Exceeded.MaxScanTime"}, "MaxScanTime"},
		"no packstation.ldb":          {[8]string{virus, enc, "", behind, disk, lzma, virus, size}, "copy packstation.ldb"},
		"only encrypted":              {[8]string{virus, enc, enc, behind, disk, lzma, virus, size}, "copy packstation.ldb"},
		"no packstation.yar":          {[8]string{virus, enc, closed, "", disk, lzma, virus, size}, "copy packstation.yar"},
		"only packstation.ldb":        {[8]string{virus, enc, closed, closed, disk, lzma, virus, size}, "copy packstation.yar"},
		"no PCREMaxFileSize":          {[8]string{virus, enc, closed, behind, disk, lzma, "", size}, "set PCREMaxFileSize to 2047M"},
		"the end is a gap":            {[8]string{virus, enc, closed, behind, disk, lzma, closed, size}, "set PCREMaxFileSize to 2047M"},
		"packstation.ldb is cut":      {[8]string{virus, enc, closed, behind, "", lzma, virus, size}, "does not have all rules of packstation.ldb (CLEAN)"},
		"packstation.yar is cut":      {[8]string{virus, enc, closed, behind, disk, "", virus, size}, "does not have all rules of packstation.yar (CLEAN)"},
		"another rule than the last":  {[8]string{virus, enc, closed, behind, disk, behind, virus, size}, "does not have all rules of packstation.yar"},
		"a signature before the last": {[8]string{virus, enc, closed, behind, closed, lzma, virus, size}, "does not have all rules of packstation.ldb (UNKNOWN)"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var n atomic.Int32
			err := daemon(t, func(_ string, conn net.Conn, r *bufio.Reader) {
				i := n.Add(1) - 1
				file, ok := received(r)
				if !ok {
					return
				}
				if i == 0 && string(file) != virusFile {
					t.Errorf("the test virus is %q", file)
				}
				if i == 3 && !bytes.Contains(file[:300], []byte("ustar")) {
					t.Errorf("no other data before the archive")
				}
				if i == 6 && (len(file) < 3<<20 || !strings.HasSuffix(string(file[3<<20:]), "\x00\x00") || !bytes.Contains(file[3<<20:], []byte(virusFile))) {
					t.Errorf("the virus is not at the end of %d bytes", len(file))
				}
				if i > 0 && i != 4 && i != 5 {
					z, err := zip.NewReader(bytes.NewReader(file), int64(len(file)))
					if err != nil || len(z.File) != 1 {
						t.Errorf("archive %d: %v", i, err)
						return
					}
					f := z.File[0]
					if i == 1 && f.Flags&1 == 0 || i == 2 && f.Method != 14 || i == 3 && f.Flags&8 == 0 || i == 7 && f.UncompressedSize64 <= 1<<20 || i == 7 && len(file) > 10<<10 {
						t.Errorf("archive %d has %+v", i, f)
					}
				}
				if a := tt.answers[i]; a != "" {
					_, _ = io.WriteString(conn, "stream: "+a+" FOUND\x00")
				} else {
					_, _ = io.WriteString(conn, "stream: OK\x00")
				}
			}).Test(t.Context())
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Errorf("%v, want %q", err, tt.want)
			}
		})
	}
	if err := engine(t, "unix://"+filepath.Join(t.TempDir(), "none")).Test(t.Context()); err == nil {
		t.Error("no error without a daemon")
	}
}

// A file that is cut off has no last rule. The check only notices this if it knows which one is last.
func TestTheLastRules(t *testing.T) {
	for file, tt := range map[string]struct{ rule, last string }{
		"packstation.ldb": {`(?m)^([^#;\s][^;]*);`, clamav.LastSignature},
		"packstation.yar": {`(?m)^rule (\w+)`, strings.TrimPrefix(clamav.LastRule, "YARA.")},
	} {
		content, err := os.ReadFile("../../files/" + file) // #nosec G304 -- one of the two names above
		if err != nil {
			t.Fatal(err)
		}
		all := regexp.MustCompile(tt.rule).FindAllStringSubmatch(string(content), -1)
		if len(all) < 5 || all[len(all)-1][1] != tt.last {
			t.Errorf("the last rule in %s is not %s: add a small file for the new one to Check", file, tt.last)
		}
	}
}

// The large files are only for a full test.
func TestCheck(t *testing.T) {
	var n atomic.Int32
	names := []string{"Eicar-Test-Signature", "Heuristics.Encrypted.Zip", "Heuristics.Packstation.NotScanned.X", "YARA.Packstation_NotScanned_X", clamav.LastSignature, clamav.LastRule}
	err := daemon(t, func(_ string, conn net.Conn, r *bufio.Reader) {
		i := int(n.Add(1)) - 1
		if file, _ := received(r); i >= len(names) || len(file) > 1000 {
			t.Errorf("file %d has %d bytes", i, len(file))
			return
		}
		_, _ = io.WriteString(conn, "stream: "+names[i]+" FOUND\x00")
	}).Check(t.Context())
	if err != nil || int(n.Load()) != len(names) {
		t.Errorf("%d files, %v", n.Load(), err)
	}
}

// The daemon remembers clean files. If the test sent the same archives again, it would not notice a changed setting.
func TestTestIsNeverTheSame(t *testing.T) {
	smaller(t, 1<<10, 1<<10)
	seen := make(chan string, 16)
	names := []string{"Eicar-Test-Signature", "Heuristics.Encrypted.Zip", "Heuristics.Packstation.NotScanned.X", "YARA.Packstation_NotScanned_X", clamav.LastSignature, clamav.LastRule, "Eicar-Test-Signature", "Heuristics.Limits.Exceeded.MaxScanSize"}
	e := daemon(t, func(_ string, conn net.Conn, r *bufio.Reader) {
		file, _ := received(r)
		seen <- string(file)
		_, _ = io.WriteString(conn, "stream: "+names[(len(seen)-1)%8]+" FOUND\x00")
	})
	for range 2 {
		if err := e.Test(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	files := make([]string, 16)
	for i := range files {
		files[i] = <-seen
	}
	for i := 1; i < 8; i++ {
		if files[i] == files[i+8] {
			t.Errorf("file %d is the same as before", i)
		}
	}
}

// virusFile is the EICAR test file, in two parts so that virus scanners leave this file alone.
const virusFile = `X5O!P%@AP[4\PZX54(P^)7CC)7}$` + `EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`

// overHTTP scans like a worker of Packstation.
type overHTTP struct{ url string }

func (o overHTTP) Scan(ctx context.Context, file io.Reader, _ int64) (scanner.Result, error) {
	content, err := io.ReadAll(file)
	if err != nil {
		return scanner.Result{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.url+"/v1/scan", bytes.NewReader(content))
	if err != nil {
		return scanner.Result{}, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return scanner.Result{}, err
	}
	defer res.Body.Close() //nolint:errcheck // it was only read
	var in struct {
		Verdict  string
		Bytes    int64
		Findings []struct{ Name string }
		Gaps     []string `json:"coverage_gaps"`
	}
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(res.Body)
		return scanner.Result{}, fmt.Errorf("status %d: %s", res.StatusCode, b)
	}
	if err := json.NewDecoder(res.Body).Decode(&in); err != nil {
		return scanner.Result{}, err
	}
	if in.Bytes != int64(len(content)) {
		return scanner.Result{}, fmt.Errorf("ClamAV got %d of %d bytes", in.Bytes, len(content))
	}
	r := scanner.Result{Verdict: in.Verdict, Gaps: in.Gaps}
	for _, f := range in.Findings {
		r.Findings = append(r.Findings, f.Name)
	}
	if in.Verdict == scanner.Unknown && len(in.Gaps) == 1 { // the name is in the text there
		if gap, name, ok := strings.Cut(strings.TrimSuffix(in.Gaps[0], ")"), " ("); ok {
			r.Gaps, r.Findings = []string{gap}, []string{name}
		}
	}
	return r, nil
}

// TestRealDaemon needs a daemon with the settings in test/clamd.conf. Run it with test/formats.sh.
func TestRealDaemon(t *testing.T) {
	address := os.Getenv("TEST_CLAMD")
	if address == "" {
		t.Skip("TEST_CLAMD is not set")
	}
	daemon := engine(t, address)
	if v, err := daemon.Version(t.Context()); err != nil || v.Engine == "" || v.SignatureTime.Year() < 2026 {
		t.Fatalf("%+v, %v", v, err)
	}
	smaller(t, clamav.MaxFile, 15<<20) // the daemon refuses a larger one here
	if err := daemon.Test(t.Context()); err != nil {
		t.Fatalf("the test of the daemon: %v", err)
	}
	s := httptest.NewServer(service.New(daemon).Handler())
	defer s.Close()
	e := overHTTP{s.URL}
	const limit = 20 << 20 // MaxFileSize and MaxScanSize
	filler := func(n int64) io.Reader { return io.LimitReader(zeros{}, n) }
	for name, tt := range map[string]struct {
		file io.Reader
		want scanner.Result
	}{
		"text":                    {strings.NewReader("hello"), scanner.Result{Verdict: "CLEAN"}},
		"empty":                   {strings.NewReader(""), scanner.Result{Verdict: "CLEAN"}},
		"at the limit":            {filler(limit), scanner.Result{Verdict: "CLEAN"}},
		"virus":                   {strings.NewReader(virusFile), scanner.Result{Verdict: "MALICIOUS", Findings: []string{"Eicar-Test-Signature"}}},
		"virus in a zip":          {zipped(t, false, strings.NewReader(virusFile)), scanner.Result{Verdict: "MALICIOUS", Findings: []string{"Eicar-Test-Signature"}}},
		"encrypted zip":           {zipped(t, true, strings.NewReader("0123456789abcdef")), scanner.Result{Verdict: "UNKNOWN", Findings: []string{"Heuristics.Encrypted.Zip"}, Gaps: []string{"Encrypted content"}}},
		"virus in a zip in a zip": {zipped(t, false, zipped(t, false, strings.NewReader(virusFile))), scanner.Result{Verdict: "MALICIOUS", Findings: []string{"Eicar-Test-Signature"}}},
		"entry above the limit":   {zipped(t, false, filler(limit+1)), scanner.Result{Verdict: "UNKNOWN", Findings: []string{"Heuristics.Limits.Exceeded.MaxScanSize"}, Gaps: []string{"Content above 2 GB"}}},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := e.Scan(t.Context(), tt.file, 0); err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("%+v, %v; want %+v", got, err, tt.want)
			}
		})
	}
	t.Run("archives", func(t *testing.T) { archives(t, e) })
	if got, err := e.Scan(t.Context(), filler(limit+1), 0); err == nil || !strings.Contains(err.Error(), "status 500: "+clamav.ErrStreamSize.Error()) {
		t.Errorf("above the limit: %+v, %v", got, err)
	}
}

// zipped returns a zip with one entry. If it is marked as encrypted, its content is not really that.
func zipped(t *testing.T, encrypted bool, content io.Reader) io.Reader {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	h := &zip.FileHeader{Name: "entry", Method: zip.Deflate}
	if encrypted {
		h.Method, h.Flags = zip.Store, 1
	}
	w, err := z.CreateHeader(h)
	if err == nil {
		_, err = io.Copy(w, content)
	}
	if err = errors.Join(err, z.Close()); err != nil {
		t.Fatal(err)
	}
	return &b
}

// archives has the beginning of each kind of archive that ClamAV does not open completely, or not always.
func archives(t *testing.T, e overHTTP) {
	random := func(n int) string {
		b := make([]byte, n)
		_, _ = rand.Read(b)
		return string(b)
	}
	at := func(offset int, magic string) string { return strings.Repeat("\x00", offset) + magic }
	part := func(method byte) string {
		return "PK\x03\x04\x14\x00\x00\x00" + string([]byte{method, 0}) + random(16) + "\x01\x00\x00\x00b"
	}
	streamed := func(entries ...string) string { // the sizes follow after the content
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		for _, name := range entries {
			w, err := z.Create(name)
			if err == nil {
				_, err = io.WriteString(w, random(100))
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	tarred := func(name, content string) string {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		err := w.WriteHeader(&tar.Header{Name: name, Size: int64(len(content)), Mode: 0o600})
		if err == nil {
			_, err = io.WriteString(w, content)
		}
		if err = errors.Join(err, w.Close()); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	const ustar, gz = "ustar\x0000", "\x1f\x8b\x08\x00"
	block := func(content string) string { return content + strings.Repeat("\x00", -len(content)&511) }
	header := func(kind, magic, size string) string { // of a tar file, with fields that archive/tar does not write
		b := make([]byte, 512)
		for i, field := range map[int]string{0: "a", 100: "0000644\x000000000\x000000000\x00", 124: size, 136: "00000000000\x00        ", 156: kind, 257: magic} {
			copy(b[i:], field)
		}
		sum := 0
		for _, c := range b {
			sum += int(c)
		}
		copy(b[148:], fmt.Sprintf("%06o\x00 ", sum))
		return string(b)
	}
	digits := func(n int) string { return fmt.Sprintf("%011o\x00", n) }
	checksum := func(format, header string) string { // written in another way
		sum, err := strconv.ParseInt(header[148:154], 8, 32)
		if err != nil {
			t.Fatal(err)
		}
		return header[:148] + fmt.Sprintf(format, sum)[:8] + header[156:]
	}
	binarySum := func(header string) string { // in base 256
		sum, err := strconv.ParseUint(header[148:154], 8, 16)
		if err != nil {
			t.Fatal(err)
		}
		return header[:148] + "\x80\x00\x00\x00\x00\x00" + string([]byte{byte(sum >> 8), byte(sum)}) + header[156:] //nolint:gosec // below 65536
	}
	signedSum := func(header, sum string, want int) string { // some programs add signed bytes, so the sum can be a small number
		b := []byte(header)
		copy(b[136:], "777777777777        ")
		n := 0
		for _, c := range b {
			n += int(int8(c)) //nolint:gosec // as they do
		}
		for i := 300; n > want; i++ {
			step := min(n-want, 128)
			b[i] = byte(-step) //nolint:gosec // a negative number
			n -= step
		}
		copy(b[148:], sum)
		return string(b)
	}
	record := func(magic, content string) string { // for the file behind it
		content = fmt.Sprintf("%d %s\n", len(content)+4, content) // from 10 to 99 bytes
		return header("x", magic, digits(len(content))) + block(content)
	}
	packed := block(gz + random(300))
	end := at(1024, "")
	// One entry with its size in front, and what is changed in the header in front of it and in the end record.
	stored := func(header, end map[int]byte) string {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		w, err := z.CreateRaw(&zip.FileHeader{Name: "a", CompressedSize64: 100, UncompressedSize64: 100})
		if err == nil {
			_, err = io.WriteString(w, random(100))
		}
		if err = errors.Join(err, z.Close()); err != nil {
			t.Fatal(err)
		}
		file := b.Bytes()
		for i, c := range header {
			file[i] = c
		}
		for i, c := range end {
			file[len(file)-22+i] = c
		}
		return string(file)
	}
	zip64 := func(file string) string { // with a second end record in front of the first
		end := []byte(file[len(file)-22:])
		record := make([]byte, 76)
		copy(record, "PK\x06\x06\x2c")
		record[24], record[32] = 1, 1
		copy(record[40:], end[12:16])
		copy(record[48:], end[16:20])
		copy(record[56:], "PK\x06\x07")
		binary.LittleEndian.PutUint32(record[64:], uint32(len(file)-22)) //nolint:gosec // small
		record[72] = 1
		for i := 8; i < 20; i++ {
			end[i] = 0xff
		}
		return file[:len(file)-22] + string(record) + string(end)
	}
	kotlin := "\x00\x00\x00\x03\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x07\x0a\xfe\x16\x0a\x03Any" + strings.Repeat("\x0aAnnotation", 20)
	longRecord := func(last string) string { // the last line is in the second block
		content := "600 comment=" + strings.Repeat("a", 587) + "\n" + fmt.Sprintf("%d %s\n", len(last)+4, last)
		return header("x", ustar, digits(len(content))) + block(content)
	}
	empty := header("0", ustar, digits(0))
	otherSize := map[int]byte{18: 1, 22: 1}
	const bzip2 = "BZh91AY&SY"
	disk := gptDisk(512, random(4096))
	backupOnly := disk[:512] + at(33*512, "") + disk[34*512:]
	virusDisk := gptDisk(512, virusFile)
	for name, content := range map[string]string{
		"exactly: VHD of fixed size": fixedVHD(random(64 << 10)), "VHD of fixed size, a few bytes behind it": fixedVHD(random(64 << 10)), "exactly: VHD of fixed size, empty": fixedVHD(at(64<<10, "")),
		"exactly: VHD of fixed size with a GPT": fixedVHD(disk), "VHD of fixed size with a GPT, a few bytes behind it": fixedVHD(disk), "exactly: VHD of fixed size with a GPT, only the backup": fixedVHD(backupOnly),
		"exactly: GPT disk": disk, "GPT disk, a few bytes behind it": disk, "exactly: GPT disk, only the backup": backupOnly, "GPT disk, only the backup, a few bytes behind it": backupOnly,
		"exactly: GPT disk with sectors of 4096 bytes": gptDisk(4096, random(4096)), "exactly: GPT disk behind 1 kB of other data": random(1000) + disk,
		// The header can be longer than 92 bytes.
		"exactly: GPT disk with a longer header":                           strings.ReplaceAll(disk, "EFI PART\x00\x00\x01\x00\x5c", "EFI PART\x00\x00\x01\x00\x60"),
		"exactly: GPT disk with a longer header and sectors of 4096 bytes": strings.ReplaceAll(gptDisk(4096, random(4096)), "EFI PART\x00\x00\x01\x00\x5c", "EFI PART\x00\x00\x01\x00\x60"),
		// It could hide a disk, so an ISO image is no exception.
		"exactly: GPT disk that is an ISO image too": disk[:34*512] + isoImage("a text")[34*512:] + disk[34*512:],
		"7z": "7z\xbc\xaf\x27\x1c", "7z in a program": random(3000) + "7z\xbc\xaf\x27\x1c",
		"ARJ": "\x60\xea\x28\x00\x1e\x0b\x01\x00\x10\x00\x02", "ARJ in a program": random(3000) + "\x60\xea\x28\x00\x1e\x0b\x01\x00\x10\x00\x02",
		"ACE": random(7) + "**ACE**", "deb": "!<arch>\ndebian-binary", "RPM": "\xed\xab\xee\xdb\x03\x00",
		"zstd": "\x28\xb5\x2f\xfd", "zstd after a frame to skip": "\x50\x2a\x4d\x18", "lz4": "\x04\x22\x4d\x18", "old lz4": "\x02\x21\x4c\x18",
		"lzop": "\x89LZO\x00\x0d\x0a\x1a\x0a", "lzip": "LZIP\x01", "lzma": "\x5d\x00\x00\x80\x00", "compress": "\x1f\x9d\x90",
		"two bzip2 streams": bzip2 + random(100) + bzip2, "zip with LZMA": part(14), "zip with PPMd": part(98), "zip with zstd": part(93), "zip with xz": part(95),
		"zip64":                             "PK\x03\x04\x2d\x00\x00\x00\x08\x00" + random(8) + "\xff\xff\xff\xff\xff\xff\xff\xff",
		"streamed zip behind other data":    random(100) + streamed("a"),
		"exactly: tar with a zip behind it": tarred("a", "b") + streamed("a"), "exactly: two zips": read(t, zipped(t, false, strings.NewReader("b"))) + streamed("a"),
		"exactly: first bytes of a tar": at(257, "ustar\x00") + streamed("a"), "exactly: first bytes of an ISO": at(32769, "CD001") + streamed("a"), "exactly: first bytes of an OLE file": "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + streamed("a"),
		"exactly: first bytes of a cab": "MSCF" + random(100) + streamed("a"), "exactly: first bytes of a cpio": "070707" + random(100) + streamed("a"), "exactly: first bytes of a RAR": "Rar!\x1a\x07\x00" + random(100) + streamed("a"),
		"exactly: first bytes of a zip": "PK\x03\x04" + random(100) + streamed("a"),
		"exactly: another size":         stored(otherSize, nil), "exactly: another size behind other data": random(300) + stored(otherSize, nil), "exactly: another size behind the first bytes of a tar": at(257, "ustar\x00") + stored(otherSize, nil),
		"exactly: a larger size": stored(map[int]byte{20: 1}, nil), "exactly: no size": stored(map[int]byte{18: 0, 22: 0}, nil), "exactly: another method": stored(map[int]byte{8: 8}, nil),
		"exactly: another size and a byte behind": stored(otherSize, nil) + "\x00", "exactly: another size between other data": random(300) + stored(otherSize, nil) + random(300),
		"exactly: another size and a wrong directory": stored(otherSize, map[int]byte{12: 5}), "exactly: another size and a wrong start": stored(otherSize, map[int]byte{19: 0x7f}),
		"exactly: another size and an end in the comment": stored(otherSize, map[int]byte{20: 22}) + "PK\x05\x06" + at(18, ""), "exactly: a zip in the comment": random(300) + stored(otherSize, map[int]byte{20: byte(len(stored(nil, nil)))}) + stored(nil, nil), //nolint:gosec // small
		"exactly: another size with ZIP64": zip64(stored(otherSize, nil)), "exactly: another method with ZIP64": zip64(stored(map[int]byte{8: 8}, nil)),
		"bzip2 with an empty stream": "BZh9\x17rE8P\x90", "lzma with another dictionary": "\x5d\x00\x10\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x00", "lzma with other settings": "\x5e\x00\x00\x80\x00\xff\xff\xff\xff\xff\xff\xff\xff\x00",
		"lzma with other settings and a size": "\x00\x00\x00\x80\x00\x10\x27\x00\x00\x00\x00\x00\x00\x00\x00", "lzma with a dictionary of 96 KiB": "\x5e\x00\x80\x01\x00\xff\xff\xff\xff\xff\xff\xff\xff\x00",
		"lzma with a dictionary of 24 MiB": "\x5e\x00\x00\x80\x01\xff\xff\xff\xff\xff\xff\xff\xff\x00", "lzma with the largest dictionary": "\x5e\xff\xff\xff\xff\x10\x27\x00\x00\x00\x00\x00\x00\x00\x00",
		"lzma with a dictionary of 20 MiB": "\x5d\x00\x00\x40\x01\xff\xff\xff\xff\xff\xff\xff\xff\x00", "lzma with a dictionary of 20 MiB and a size": "\x5d\x00\x00\x40\x01\x10\x27\x00\x00\x00\x00\x00\x00\x00\x00", "lzma with other settings, 20 MiB and a size": "\x5e\x00\x00\x40\x01\x10\x27\x00\x00\x00\x00\x00\x00\x00\x00",
		"lzma with other settings, 64 KiB and a size": "\x5e\x00\x00\x01\x00\x10\x27\x00\x00\x00\x00\x00\x00\x00\x00", "lzma with a dictionary that begins like a cache of Gradle": "\x44\x00\x00\x18\x00\xff\xff\xff\xff\xff\xff\xff\xff\x00\x00\x00\x00",
		"lzma that begins like a cache of Gradle": "\x44\x00\x00\x18\x10\xff\xff\xff\xff\xff\xff\xff\xff\x00\x01\x01\x01", "exactly: start of a Kotlin file": kotlin[:100], "a Kotlin file with other data in its names": kotlin[:125] + "\xff",
		"lzma with other settings and a dictionary of 5000 bytes": "\x5e\x88\x13\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x00", "lzma with another first byte of the data": "\x5e\x88\x13\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x01", "lzma that begins like a Kotlin file": "\x00\x00\x00\x03\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x07\x0a\xfe\x16\x0a", "lzma with a size and another first byte": "\x5e\x00\x00\x80\x00\x10\x27\x00\x00\x00\x00\x00\x00\x01\x00", "lzma with a dictionary of 5000 bytes and a size": "\x5d\x88\x13\x00\x00\x10\x27\x00\x00\x00\x00\x00\x00\x01\x00",
		"exactly: tar, size in a record": record(ustar, "size=304") + header("0", ustar, digits(0)) + packed + end, "exactly: tar, size in base 256": header("0", ustar, "\x80"+at(9, "\x01\x30")) + packed + end,
		"exactly: tar, size behind a zero byte": header("0", ustar, "\x000000000460") + packed + end, "exactly: tar, size with ten digits": header("0", ustar, "0000000460") + packed + end,
		"exactly: tar, size of 2 GB": header("0", ustar, digits(1<<31)) + packed + end, "exactly: tar, type A": header("A", ustar, digits(304)) + packed + end, "exactly: tar, directory with a size": header("5", ustar, digits(304)) + packed + end,
		"exactly: tar, sparse file": record(ustar, "GNU.sparse.major=1") + header("0", ustar, digits(304)) + packed + end, "exactly: tar, other data behind a file": header("0", ustar, digits(5)) + block("hello") + packed + end, "exactly: tar, type A behind another file": header("0", ustar, digits(3000)) + strings.Repeat(block("hello"), 6) + header("A", ustar, digits(304)) + packed + end,
		"exactly: tar, long record":  header("x", ustar, digits(1100)) + block("1100 path="+strings.Repeat("a", 1089)+"\n") + header("0", ustar, digits(304)) + packed + end,
		"exactly: tar, empty record": header("x", ustar, digits(0)) + header("0", ustar, digits(304)) + packed + end, "exactly: tar, behind an old header": header("0", "", digits(1)) + block("a") + record(ustar, "size=304") + header("0", ustar, digits(0)) + packed + end,
		"exactly: old tar, size in a record": record("", "size=304") + header("0", "", digits(0)) + packed + end, "exactly: old tar, size behind a zero byte": header("0", "", "\x000000000460") + packed + end, "exactly: old tar, type A": header("A", "", digits(304)) + packed + end,
		"exactly: tar, size in a record and a header as content": record(ustar, "size=512") + empty + empty + end, "exactly: tar, size in the second block of a record": longRecord("size=512") + empty + empty + end,
		"exactly: tar, sparse file in the second block of a record": longRecord("GNU.sparse.major=1") + header("0", ustar, digits(304)) + packed + end,
		"exactly: tar, sparse file with its real size":              record(ustar, "GNU.sparse.realsize=304") + header("0", ustar, digits(1)) + packed + end,
		"exactly: old tar": header("0", "", digits(5)) + block("hello") + end, "exactly: old tar, LZ4 in an entry of type A": header("A", "", digits(304)) + block("\x04\x22\x4d\x18"+random(300)) + end,
		"exactly: old tar, tar in an entry of type A": header("A", "", digits(1024)) + header("0", ustar, digits(304)) + packed + end, "exactly: old tar, tab before the checksum": checksum("\t%06o\x00", header("A", "", digits(304))) + packed + end,
		"exactly: old tar, text behind the checksum": checksum("%05o\x00zz", header("A", "", digits(304))) + packed + end, "exactly: old tar, checksum in base 256": binarySum(header("0", "", digits(304))) + packed + end,
		"exactly: old tar, checksum of one digit": signedSum(header("A", "", digits(304)), "5\x00zzzzzz", 5) + packed + end, "exactly: old tar, checksum of two digits": signedSum(header("A", "", digits(304)), "57\x00zzzzz", 0o57) + packed + end,
		"exactly: tar, tab before the checksum": checksum("\t%06o\x00", header("A", ustar, digits(304))) + packed + end, "exactly: tar, text behind the checksum": checksum("%05o\x00zz", header("A", ustar, digits(304))) + packed + end,
		"exactly: tar, checksum in base 256": strings.Replace(binarySum(header("0", ustar, digits(304))), "\x80\x00", "\x81\x00", 1) + packed + end, "exactly: tar, behind an empty block": at(512, "") + header("0", ustar, digits(304)) + packed + end,
		"exactly: too many ends of a zip": strings.Repeat("PK\x05\x06", 1000000),
		"SquashFS":                        "hsqs", "ext4": at(1080, "\x53\xef\x01\x00\x01\x00"), "FAT16": at(54, "FAT16   "), "FAT32": at(82, "FAT32   "), "NTFS": at(3, "NTFS    "), "XFS": "XFSB", "btrfs": at(65600, "_BHRfS_M"),
		"qcow2": "QFI\xfb", "VMDK": "KDMV", "VHDX": "vhdxfile", "VHD": "conectix", "VDI": at(64, "\x7f\x10\xda\xbe"),
	} {
		if !strings.HasPrefix(name, "exactly: ") {
			content += random(200)
		}
		for where, file := range map[string]string{"alone": content, "in a zip": read(t, zipped(t, false, strings.NewReader(content))), "in a tar": tarred("a", content)} {
			r, err := e.Scan(t.Context(), strings.NewReader(file), 0)
			if err != nil || r.Verdict != scanner.Unknown || !strings.Contains(strings.ReplaceAll(strings.Join(r.Findings, ""), "_", "."), "Packstation.NotScanned.") || len(r.Gaps) != 1 {
				t.Errorf("%s, %s: %+v, %v", name, where, r, err)
			}
		}
	}
	for name, file := range map[string]string{
		"VHD of fixed size": fixedVHD(virusDisk), "GPT disk, a few bytes behind it": virusDisk + random(200), "GPT disk, only the backup": virusDisk[:512] + at(33*512, "") + virusDisk[34*512:] + random(200),
	} {
		if r, err := e.Scan(t.Context(), strings.NewReader(file), 0); err != nil || r.Verdict == scanner.Clean || r.Verdict == "" {
			t.Errorf("a virus in a %s: %+v, %v", name, r, err)
		}
	}
	if r, err := e.Scan(t.Context(), strings.NewReader(isoImage(virusFile)), 0); err != nil || r.Verdict != scanner.Malicious {
		t.Errorf("a virus in an ISO image: %+v, %v", r, err) // ClamAV opens it, so a normal one can be clean
	}
	document := streamed("a.xml", "b.xml")
	// The number is where a tar file has its checksum. That would be 53244 in octal, so only the last 8 bits are right.
	numbers := strings.Repeat("7 ", 74) + "244     " + strings.Repeat("7 ", 1000)
	inZip := func(content string) string { // without compression
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		w, err := z.CreateRaw(&zip.FileHeader{Name: "a.jar", CRC32: crc32.ChecksumIEEE([]byte(content)), CompressedSize64: uint64(len(content)), UncompressedSize64: uint64(len(content))})
		if err == nil {
			_, err = io.WriteString(w, content)
		}
		if err = errors.Join(err, z.Close()); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	for name, file := range map[string]string{
		"document": document, "tar": tarred("a.docx", document), "zip": read(t, zipped(t, false, strings.NewReader(document))),
		"sizes in front": stored(nil, nil), "sizes in front, behind other data": random(300) + stored(nil, nil), "sizes in front, between other data": random(300) + stored(nil, nil) + random(300),
		"sizes in both places": stored(map[int]byte{6: 8}, nil), "comment": stored(nil, map[int]byte{20: 5}) + "hello", "program that knows the marks": "\x7fELF" + strings.Repeat("PK\x05\x06PK\x01\x02PK\x03\x04PK\x06\x07\xff\x7f\xff\x7f\xff\x7f", 20) + random(300), "empty zip": "PK\x05\x06" + at(18, ""),
		"zip in a zip without compression": inZip(document), "twice": inZip(inZip(stored(nil, nil))), "ZIP64 end": zip64(stored(nil, nil)), "ZIP64 end in a tar": tarred("a", zip64(document)),
		"tar with a record": record(ustar, "path=some/file") + header("0", ustar, digits(304)) + packed + end, "tar with a directory": header("5", ustar, digits(0)) + header("0", ustar, digits(304)) + packed + end, "tar of GNU": header("L", "ustar  \x00", digits(5)) + block("name") + header("0", "ustar  \x00", digits(304)) + packed + end,
		"tar with spaces before the size": header("0", ustar, "        460 ") + packed + end, "tar with an empty file": header("0", ustar, digits(0)) + header("0", ustar, digits(0)) + end,
		"tar with text behind the checksum": checksum("%05o\x00zz", header("0", ustar, digits(304))) + packed + end, "zero bytes": at(2048, ""), "numbers": strings.Repeat("1234567 ", 1000), "numbers with the last bits of a checksum": numbers, "a short file with numbers": strings.Repeat("7 ", 120), "one byte too short for a tar": strings.Repeat("7 ", 256)[:511], "one block of numbers": strings.Repeat("7 ", 256), "one byte more than a block": strings.Repeat("7 ", 256) + "7", "a few bytes": "\x01\x00\x00\x10\x00\x01", "old tar with a wrong checksum": header("0", "", digits(5))[:511] + "x" + block("hello") + end,
		"ISO image": isoImage("a text"), "ISO image in a zip": read(t, zipped(t, false, strings.NewReader(isoImage("a text")))), "ISO image in a tar": tarred("a.iso", isoImage("a text")),
		"program that knows disk images": "\x7fELF" + random(100) + "EFI PART\x00conectix\x00" + random(100), "text about disk images": strings.Repeat("The mark is EFI PART or conectix.\n", 200),
		"only one word": strings.Repeat("ustar", 1000000), "tar with these words": tarred("a", strings.Repeat("ustar size=1 GNU.sparse.major=1 ", 1000)), "log file": strings.Repeat("GET /index.html 200 size=1234 ustar\n", 10000),
		"text with a bracket in front": "]" + strings.Repeat(" some text,\n", 100), "Kotlin file": kotlin + random(100), "cache of Gradle": "\x44\x00\x00\x18\x10\xff\xff\xff\xff\xff\xff\xff\xff" + at(8, "\x04") + random(100),
		"numbers with a bracket in front": "]\x00\x01\x00\x00\x10\x27\x00\x00\x00\x00\x00\x00\x00" + strings.Repeat("\xfe", 100), "a number and zero bytes": "\x00\x00\x00\x01" + at(100, ""),
		"header of a tar at another place":    strings.Repeat("x", 100) + header("A", ustar, digits(304)) + packed + end,
		"random data with a bracket in front": "]" + strings.Repeat("\xfe", 100), "numbers of 32 bits": strings.Repeat("\x01\x00\x00\x00\x00\x00\x00\x00", 100),
		"one bzip2 stream": bzip2 + random(100), "random data": random(10 << 20), // all short patterns are in it somewhere
	} {
		if r, err := e.Scan(t.Context(), strings.NewReader(file), 0); err != nil || r.Verdict != scanner.Clean {
			t.Errorf("%s: %+v, %v", name, r, err)
		}
	}
	// A gap must not hide what was found, also if both are in the same bytes. The marker is in scripts/test.ndb: ClamAV
	// finds the EICAR test file only at the start of a file.
	for name, start := range map[string]string{
		"deb": "!<arch>\ndebian-binary   0           0     0     100644  68        `\n", "lz4": "\x04\x22\x4d\x18\x64\x40\xa7\x44\x00\x00\x80",
	} {
		if r, err := e.Scan(t.Context(), strings.NewReader(start+"PACKSTATION-HARMLESS-TEST-MARKER"), 0); err != nil || r.Verdict != scanner.Malicious {
			t.Errorf("a virus in %s: %+v, %v", name, r, err)
		}
	}
	// ClamAV skips all signatures behind a rule that ends with an error, and does not say so. This one is behind all of ours,
	// see test/test.yar. Some rules only fail when their words are not in the file, others when they are.
	for name, file := range map[string]string{
		"text": "", "random data": random(1 << 20), "zip": stored(nil, nil), "ZIP64": zip64(stored(nil, nil)), "ends of a zip": strings.Repeat("PK\x05\x06", 3), "entries of a zip": strings.Repeat("PK\x01\x02", 3),
		"tar": tarred("a", "b"), "ustar": "ustar", "words of a record": " size= GNU.sparse.major=", "gzip": gz, "bzip2": bzip2, "PDF": "%PDF-", "one block": at(512, ""), "ustar in place": at(257, "ustar"),
		"a bracket": "]", "Kotlin file": kotlin, "lzma": "\x5e\x88\x13\x00\x00\x10\x27\x00\x00\x00\x00\x00\x00\x00",
	} {
		for where, file := range map[string]string{"behind": file + "PACKSTATION-HARMLESS-LAST-RULE", "in front": "PACKSTATION-HARMLESS-LAST-RULE" + file} {
			if r, err := e.Scan(t.Context(), strings.NewReader(file), 0); err != nil || r.Verdict != scanner.Malicious {
				t.Errorf("the last rule, %s %s: %+v, %v", where, name, r, err)
			}
		}
	}
	var both bytes.Buffer
	z := zip.NewWriter(&both)
	w, err := z.CreateRaw(&zip.FileHeader{Name: "a", Method: 14, CompressedSize64: 50, UncompressedSize64: 50})
	if err == nil {
		_, err = io.WriteString(w, random(50))
	}
	if err == nil {
		w, err = z.Create("b")
	}
	if err == nil {
		_, err = io.WriteString(w, virusFile)
	}
	if err = errors.Join(err, z.Close()); err != nil {
		t.Fatal(err)
	}
	if r, err := e.Scan(t.Context(), &both, 0); err != nil || r.Verdict != scanner.Malicious {
		t.Errorf("a virus next to a gap: %+v, %v", r, err)
	}
}

// gptDisk returns a disk with a GUID partition table, its backup at the end and one partition.
func gptDisk(sector int, content string) string {
	entries := 128 * 128 / sector // sectors for the list of partitions
	first := 2 + entries
	last := first + (len(content)+sector-1)/sector - 1
	disk := make([]byte, (last+1+entries+1)*sector)
	end := len(disk)/sector - 1
	disk[450], disk[454], disk[510], disk[511] = 0xee, 1, 0x55, 0xaa // for programs that do not know the table
	le := binary.LittleEndian
	le.PutUint32(disk[458:], uint32(end)) //nolint:gosec // small
	copy(disk[first*sector:], content)
	list := make([]byte, 128*128)
	copy(list, "\xa2\xa0\xd0\xeb\xe5\xb9\x33\x44\x87\xc0\x68\xb6\xb7\x26\x99\xc7"+"a partition here") // the type for data, and an ID
	le.PutUint64(list[32:], uint64(first))                                                            //nolint:gosec // small
	le.PutUint64(list[40:], uint64(last))                                                             //nolint:gosec // small
	for _, place := range []struct{ header, other, list int }{{1, end, 2}, {end, 1, last + 1}} {
		h := disk[place.header*sector:][:92]
		copy(h, "EFI PART\x00\x00\x01\x00\x5c")
		for i, n := range map[int]int{24: place.header, 32: place.other, 40: first, 48: last, 72: place.list} {
			le.PutUint64(h[i:], uint64(n)) //nolint:gosec // small
		}
		copy(h[56:], "the disk of test")
		le.PutUint32(h[80:], 128)
		le.PutUint32(h[84:], 128)
		le.PutUint32(h[88:], crc32.ChecksumIEEE(list))
		le.PutUint32(h[16:], crc32.ChecksumIEEE(h))
		copy(disk[place.list*sector:], list)
	}
	return string(disk)
}

// fixedVHD returns a virtual disk of fixed size: the disk, and a footer.
func fixedVHD(disk string) string {
	f := make([]byte, 512)
	copy(f, "conectix\x00\x00\x00\x02\x00\x01\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff")
	copy(f[28:], "test\x00\x01\x00\x00Wi2k")
	be := binary.BigEndian
	be.PutUint64(f[40:], uint64(len(disk)))
	be.PutUint64(f[48:], uint64(len(disk)))
	be.PutUint32(f[60:], 2) // of fixed size
	copy(f[68:], "the disk of test")
	var sum uint32
	for _, c := range f {
		sum += uint32(c)
	}
	be.PutUint32(f[64:], ^sum)
	return disk + string(f)
}

// isoImage returns an ISO 9660 image with one file.
func isoImage(content string) string {
	const sector = 2048
	both := func(b []byte, n int) { // a number of 32 bits in both byte orders
		binary.LittleEndian.PutUint32(b, uint32(n))  //nolint:gosec // small
		binary.BigEndian.PutUint32(b[4:], uint32(n)) //nolint:gosec // small
	}
	entry := func(name string, flags byte, at, size int) []byte {
		b := make([]byte, (33+len(name)+1)&^1)
		b[0], b[25], b[28], b[31], b[32] = byte(len(b)), flags, 1, 1, byte(len(name)) //nolint:gosec // small
		both(b[2:], at)
		both(b[10:], size)
		copy(b[18:], "\x7e\x0c\x1e\x0c")
		copy(b[33:], name)
		return b
	}
	iso := make([]byte, 20*sector+(len(content)+sector-1)/sector*sector)
	volume := iso[16*sector:]
	copy(volume, "\x01CD001\x01")
	copy(volume[8:], strings.Repeat(" ", 64))
	both(volume[80:], len(iso)/sector)
	volume[120], volume[123], volume[124], volume[127] = 1, 1, 1, 1
	volume[129], volume[130] = sector>>8, sector>>8
	copy(volume[156:], entry("\x00", 2, 18, sector))
	volume[881] = 1
	copy(iso[17*sector:], "\xffCD001\x01")
	copy(iso[18*sector:], slices.Concat(entry("\x00", 2, 18, sector), entry("\x01", 2, 18, sector), entry("A.TXT;1", 0, 20, len(content))))
	copy(iso[20*sector:], content)
	return string(iso)
}

func read(t *testing.T, r io.Reader) string {
	t.Helper()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// An upload that was cut ends with io.ErrUnexpectedEOF in net/http, and io.ReadFull says the same at the end of a file.
func TestACutUploadIsNotTheEnd(t *testing.T) {
	complete := make(chan bool, 1)
	e := daemon(t, func(_ string, conn net.Conn, r *bufio.Reader) {
		_, ok := received(r)
		complete <- ok
		_, _ = io.WriteString(conn, "stream: OK\x00")
	})
	r, err := e.Scan(t.Context(), io.MultiReader(strings.NewReader("half"), iotest.ErrReader(io.ErrUnexpectedEOF)), 0)
	if in := (*scanner.InputError)(nil); !errors.As(err, &in) || r.Verdict != "" {
		t.Errorf("%+v, %v", r, err)
	}
	if <-complete {
		t.Error("the daemon was told that the file is complete")
	}
}
