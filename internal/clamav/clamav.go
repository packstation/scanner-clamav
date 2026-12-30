// Package clamav sends files to a ClamAV daemon and says what its answers mean.
package clamav

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/packstation/scanner-clamav/internal/scanner"
)

const (
	dialTimeout = 10 * time.Second
	maxAnswer   = 4 << 10
	chunk       = 64 << 10
)

// MaxFile is the largest file that the daemon can read. StreamMaxLength, MaxFileSize and MaxScanSize must all have this
// value. ClamAV cannot read more than 2 GiB.
const MaxFile = 2047 << 20

// Errors with a known reason. All others contain what the daemon or the network has said.
var (
	ErrScanTime   = &scanner.TimeError{Err: errors.New("the scan took longer than the MaxScanTime of ClamAV")}
	ErrStreamSize = errors.New("the StreamMaxLength of ClamAV is too low: it must be 2047M")
)

// Engine is a ClamAV daemon.
type Engine struct{ network, address string }

// New returns the daemon at an address such as unix:///run/clamav/clamd.sock or tcp://clamav:3310. It does not connect.
func New(address string) (*Engine, error) {
	u, err := url.Parse(address)
	if err != nil {
		return nil, errors.New("not an address")
	}
	switch {
	case u.User != nil || u.RawQuery != "" || u.Fragment != "":
	case u.Scheme == "unix" && u.Host == "" && len(u.Path) > 1:
		return &Engine{"unix", u.Path}, nil
	case u.Scheme == "tcp" && u.Hostname() != "" && u.Port() != "" && u.Path == "":
		return &Engine{"tcp", u.Host}, nil
	}
	return nil, errors.New("must be like unix:///run/clamav/clamd.sock or tcp://clamav:3310")
}

// Version asks the daemon for its version. A daemon without signatures finds nothing, so that is an error.
func (e *Engine) Version(ctx context.Context) (scanner.Version, error) {
	answer, _, err := e.ask(ctx, "VERSION", nil)
	if err != nil {
		return scanner.Version{}, err
	}
	// ClamAV 1.5.5/28210/Sun Dec 13 06:26:32 2026
	engine, rest, _ := strings.Cut(answer, "/")
	signatures, at, _ := strings.Cut(rest, "/")
	number, isClamAV := strings.CutPrefix(engine, "ClamAV ")
	if !isClamAV {
		return scanner.Version{}, fmt.Errorf("clamav: unexpected answer %q", answer)
	}
	if signatures == "" {
		return scanner.Version{}, errors.New("clamav: the daemon has no signatures")
	}
	t, err := time.Parse(time.ANSIC, at) // it is the local time of the daemon, without the time zone
	if err != nil {
		return scanner.Version{}, fmt.Errorf("clamav: unexpected answer %q", answer)
	}
	if time.Until(t) > 24*time.Hour { // they would count as new for too long
		return scanner.Version{}, fmt.Errorf("clamav: the signatures are from the future (%s): check the clocks", at)
	}
	return scanner.Version{Engine: number, Signatures: signatures, SignatureTime: t}, nil
}

const tooLarge = "Content above 2 GB"

// Scan sends a file to the daemon. The error is a *scanner.InputError if the file could not be read to its end. A file
// above MaxFile is read, but not sent.
func (e *Engine) Scan(ctx context.Context, file io.Reader, size int64) (scanner.Result, error) {
	if size > MaxFile {
		if _, err := io.Copy(io.Discard, file); err != nil {
			return scanner.Result{}, &scanner.InputError{Err: err}
		}
		return scanner.Result{Verdict: scanner.Unknown, Gaps: []string{tooLarge}}, nil
	}
	answer, sent, err := e.ask(ctx, "INSTREAM", file)
	if err != nil {
		return scanner.Result{}, err
	}
	r, err := meaning(answer)
	if err == nil {
		r.Bytes = sent
	}
	return r, err
}

// meaning is strict: only the exact answer for a clean file makes it clean.
func meaning(answer string) (scanner.Result, error) {
	if answer == "stream: OK" {
		return scanner.Result{Verdict: scanner.Clean}, nil
	}
	if strings.HasPrefix(answer, "INSTREAM size limit exceeded") {
		return scanner.Result{}, ErrStreamSize
	}
	name, ok := strings.CutPrefix(answer, "stream: ")
	name, found := strings.CutSuffix(name, " FOUND")
	if !ok || !found || name == "" {
		return scanner.Result{}, fmt.Errorf("clamav: unexpected answer %q", answer)
	}
	switch {
	case name == limits+"MaxScanTime": // a busy computer can be the reason, so another attempt can work
		return scanner.Result{}, ErrScanTime
	// The daemon reports these like a detection, although it means that it did not see everything.
	case strings.HasPrefix(name, "Heuristics.Limits."), strings.HasPrefix(name, encrypted), strings.HasPrefix(name, notScanned), strings.HasPrefix(name, notScannedRule):
		return scanner.Result{Verdict: scanner.Unknown, Findings: []string{name}, Gaps: []string{gap(name)}}, nil
	case strings.HasPrefix(name, "Heuristics."):
		return scanner.Result{Verdict: scanner.Suspicious, Findings: []string{name}}, nil
	}
	return scanner.Result{Verdict: scanner.Malicious, Findings: []string{name}}, nil
}

const (
	limits    = "Heuristics.Limits.Exceeded."
	encrypted = "Heuristics.Encrypted."
	// Our own signatures, in files/packstation.ldb and packstation.yar. The daemon says nothing about these files itself.
	notScanned     = "Heuristics.Packstation.NotScanned."
	notScannedRule = "YARA.Packstation_NotScanned_"
)

func gap(name string) string {
	switch name {
	case limits + "MaxFileSize", limits + "MaxScanSize":
		return tooLarge
	case limits + "MaxFiles":
		return "Too many files in the archive"
	case limits + "MaxRecursion":
		return "Archives nested too deeply"
	}
	if strings.HasPrefix(name, encrypted) {
		return "Encrypted content"
	}
	if strings.HasPrefix(name, notScanned) || strings.HasPrefix(name, notScannedRule) {
		return "An archive that ClamAV cannot open completely"
	}
	return "A part of the file"
}

// ask sends a command, with a file if there is one, and returns the answer and how much of the file the daemon got.
func (e *Engine) ask(ctx context.Context, command string, file io.Reader) (string, int64, error) {
	conn, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, e.network, e.address)
	if err != nil {
		return "", 0, &scanner.ConnectionError{Err: fmt.Errorf("clamav: %w", err)}
	}
	defer conn.Close() //nolint:errcheck // everything was read, or there is an error already
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	sent := false
	because := func(err error) error {
		if ctx.Err() != nil {
			return fmt.Errorf("clamav: %w", context.Cause(ctx))
		}
		return &scanner.ConnectionError{Err: fmt.Errorf("clamav: %w", err), Sent: sent}
	}

	var size int64
	_, err = io.WriteString(conn, "z"+command+"\x00")
	if err == nil && file != nil {
		size, err = send(conn, file)
		if in := (*scanner.InputError)(nil); errors.As(err, &in) {
			return "", size, in // closing the connection now is what tells the daemon that the file is not complete
		}
	}
	sent = err == nil // the daemon starts a scan only when it has the end of the file
	// The daemon can refuse a file before all of it was sent. Then sending fails, and the answer says why.
	answer, readErr := bufio.NewReader(io.LimitReader(conn, maxAnswer)).ReadString(0)
	answer, complete := strings.CutSuffix(answer, "\x00")
	switch {
	case complete && (err == nil || answer != "stream: OK"):
		return answer, size, nil
	case err != nil:
		return "", size, because(err)
	case errors.Is(readErr, io.EOF):
		return "", size, because(errors.New("the answer is not complete"))
	}
	return "", size, because(readErr)
}

// errCut is what a cut upload ends with here. net/http says io.ErrUnexpectedEOF then, which is also how io.ReadFull reports
// the last piece of a complete file. Mixed up, the daemon would take the beginning for all of the file.
var errCut = errors.New("the file is not complete")

type uncut struct{ io.Reader }

func (u uncut) Read(p []byte) (int, error) {
	n, err := u.Reader.Read(p)
	if errors.Is(err, io.ErrUnexpectedEOF) {
		err = errCut
	}
	return n, err
}

// send writes the file in pieces, each after its length. A length of zero is the end. It returns how much of the file was
// written.
func send(w io.Writer, file io.Reader) (sent int64, err error) {
	buf := make([]byte, 4+chunk)
	for {
		n, err := io.ReadFull(uncut{file}, buf[4:])
		end := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !end {
			return sent, &scanner.InputError{Err: err}
		}
		if n > 0 {
			binary.BigEndian.PutUint32(buf, uint32(n)) //nolint:gosec // at most chunk
			if _, err := w.Write(buf[:4+n]); err != nil {
				return sent, err
			}
			sent += int64(n)
		}
		if end {
			_, err := w.Write(make([]byte, 4))
			return sent, err
		}
	}
}
