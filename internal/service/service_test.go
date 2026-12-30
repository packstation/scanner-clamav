package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/packstation/scanner-clamav/internal/scanner"
)

func TestMain(m *testing.M) {
	log.SetOutput(io.Discard)
	m.Run()
}

// fake is an engine that does what a test says. Without a function, it works.
type fake struct {
	signatures, tests, checks, scans atomic.Int64
	reloads                          *atomic.Int64 // nil: the service cannot see them

	mu                   sync.Mutex // the detector for races does not see that a response comes after the end of a request
	version, test, check func(context.Context) error
	scan                 func(context.Context, io.Reader) (scanner.Result, error)
}

func (f *fake) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

func (f *fake) call(ctx context.Context, which *func(context.Context) error) error {
	f.mu.Lock()
	do := *which
	f.mu.Unlock()
	if do == nil {
		return nil
	}
	return do(ctx)
}

func (f *fake) Version(ctx context.Context) (scanner.Version, error) {
	return scanner.Version{Engine: "1.5.5", Signatures: fmt.Sprint(f.signatures.Load()), SignatureTime: time.Date(2026, 12, 13, 6, 26, 32, 0, time.UTC)}, f.call(ctx, &f.version)
}
func (f *fake) Test(ctx context.Context) error  { f.tests.Add(1); return f.call(ctx, &f.test) }
func (f *fake) Check(ctx context.Context) error { f.checks.Add(1); return f.call(ctx, &f.check) }
func (f *fake) Scan(ctx context.Context, file io.Reader, _ int64) (scanner.Result, error) {
	f.scans.Add(1)
	f.mu.Lock()
	do := f.scan
	f.mu.Unlock()
	if do != nil {
		return do(ctx, file)
	}
	n, err := io.Copy(io.Discard, file)
	return scanner.Result{Verdict: scanner.Clean, Bytes: n}, err
}

func serve(t *testing.T, f *fake, changes ...func(*limits)) string {
	t.Helper()
	service := New(f)
	if f.reloads != nil {
		service.Reloads = f.reloads.Load
	}
	for _, change := range changes {
		change(&service.limits)
	}
	s := httptest.NewServer(service.Handler())
	t.Cleanup(s.Close)
	return s.URL
}

// ask returns the status and the body. The status is 0 if the connection ended without a response.
func ask(t *testing.T, method, url string, file io.Reader) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, file)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer res.Body.Close() //nolint:errcheck // it was only read
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, strings.TrimSpace(string(b))
}

func version(t *testing.T, url string) (int, string) {
	t.Helper()
	return ask(t, http.MethodGet, url+"/v1/version", nil)
}

func scan(t *testing.T, url string) (int, string) {
	t.Helper()
	return ask(t, http.MethodPost, url+"/v1/scan", strings.NewReader("a file"))
}

func TestResponses(t *testing.T) {
	gone := errors.New("gone")
	for name, tt := range map[string]struct {
		result scanner.Result
		err    error
		status int
		body   string
	}{
		"clean":      {scanner.Result{Verdict: "CLEAN", Bytes: 6}, nil, 200, `{"verdict":"CLEAN","bytes":6}`},
		"malware":    {scanner.Result{Verdict: "MALICIOUS", Bytes: 6, Findings: []string{"Eicar"}}, nil, 200, `{"verdict":"MALICIOUS","bytes":6,"findings":[{"type":"malware","name":"Eicar"}]}`},
		"suspicious": {scanner.Result{Verdict: "SUSPICIOUS", Bytes: 6, Findings: []string{"Heuristics.X"}}, nil, 200, `{"verdict":"SUSPICIOUS","bytes":6,"findings":[{"type":"malware","name":"Heuristics.X"}]}`},
		"unknown":    {scanner.Result{Verdict: "UNKNOWN", Bytes: 6, Findings: []string{"Heuristics.Encrypted.Zip"}, Gaps: []string{"Encrypted content"}}, nil, 200, `{"verdict":"UNKNOWN","bytes":6,"coverage_gaps":["Encrypted content (Heuristics.Encrypted.Zip)"]}`},
		"too large":  {scanner.Result{Verdict: "UNKNOWN", Gaps: []string{"Content above 2 GB"}}, nil, 200, `{"verdict":"UNKNOWN","bytes":0,"coverage_gaps":["Content above 2 GB"]}`},
		"not reached, or stopped before it had the file": {scanner.Result{}, &scanner.ConnectionError{Err: gone}, 503, "gone"},
		"stopped with the file":                          {scanner.Result{}, &scanner.ConnectionError{Err: gone, Sent: true}, 0, "EOF"},
		"time limit":                                     {scanner.Result{}, &scanner.TimeError{Err: errors.New("too long")}, 504, "too long"},
		"any other":                                      {scanner.Result{}, errors.New("Can't allocate memory"), 500, "Can't allocate memory"},
	} {
		t.Run(name, func(t *testing.T) {
			url := serve(t, &fake{scan: func(context.Context, io.Reader) (scanner.Result, error) { return tt.result, tt.err }})
			if status, body := scan(t, url); status != tt.status || body != tt.body && (tt.status != 0 || !strings.Contains(body, tt.body)) {
				t.Errorf("%d %s", status, body)
			}
		})
	}
	url := serve(t, &fake{})
	if status, body := version(t, url); status != 200 || body != `{"engine_version":"1.5.5","signature_version":"0","signature_time":"2026-12-13T06:26:32Z"}` {
		t.Errorf("version: %d %s", status, body)
	}
	if status, _ := ask(t, http.MethodPost, url+"/v1/scan", io.MultiReader(strings.NewReader("without a length"))); status != http.StatusLengthRequired {
		t.Errorf("without Content-Length: %d", status)
	}
}

// Without its test, ClamAV can call a file clean that it cannot read.
func TestNoFileBeforeTheTest(t *testing.T) {
	f := &fake{}
	bad := atomic.Bool{}
	bad.Store(true)
	f.test = func(context.Context) error {
		if bad.Load() {
			return errors.New("set AlertEncrypted to yes")
		}
		return nil
	}
	url := serve(t, f)
	for name, ask := range map[string]func(*testing.T, string) (int, string){"version": version, "scan": scan} {
		if status, body := ask(t, url); status != 503 || !strings.Contains(body, "set AlertEncrypted to yes") {
			t.Errorf("%s: %d %s", name, status, body)
		}
	}
	if f.scans.Load() != 0 || f.tests.Load() != 1 {
		t.Errorf("%d scans, %d tests: a test that failed must not be repeated for each request", f.scans.Load(), f.tests.Load())
	}
	bad.Store(false)
	url = serve(t, f)
	if status, body := scan(t, url); status != 200 {
		t.Errorf("after the test: %d %s", status, body)
	}
}

func TestWhenItTestsAgain(t *testing.T) {
	f := &fake{}
	url := serve(t, f)
	want := func(when string, tests, checks int64) {
		t.Helper()
		if f.tests.Load() != tests || f.checks.Load() != checks {
			t.Errorf("%s: %d tests and %d checks, want %d and %d", when, f.tests.Load(), f.checks.Load(), tests, checks)
		}
	}
	version(t, url)
	scan(t, url)
	version(t, url)
	want("after a start", 1, 0)

	f.signatures.Add(1)
	scan(t, url)
	want("with other signatures", 2, 0)

	for name, tt := range map[string]struct {
		err  error
		test int64
	}{
		"an error":                  {errors.New("no space left"), 1},
		"a lost connection":         {&scanner.ConnectionError{Err: io.EOF}, 1},
		"the time limit":            {&scanner.TimeError{Err: errors.New("too long")}, 0}, // the file is the reason
		"a file that was cut":       {&scanner.InputError{Err: io.EOF}, 0},
		"a result":                  {nil, 0},
		"a daemon that has stopped": {&scanner.ConnectionError{Err: io.EOF, Sent: true}, 1},
	} {
		before := f.tests.Load()
		f.set(func() {
			f.scan = func(context.Context, io.Reader) (scanner.Result, error) {
				return scanner.Result{Verdict: "CLEAN", Bytes: 6}, tt.err
			}
		})
		scan(t, url)
		f.set(func() { f.scan = nil })
		version(t, url)
		if n := f.tests.Load() - before; n != tt.test {
			t.Errorf("after %s: %d tests, want %d", name, n, tt.test)
		}
	}

	f.set(func() { f.version = func(context.Context) error { return errors.New("not there") } })
	if status, _ := version(t, url); status != 503 {
		t.Errorf("without ClamAV: %d", status)
	}
	f.set(func() { f.version = nil })
	before := f.tests.Load()
	version(t, url)
	want("when it is back", before+1, 0)

	f = &fake{}
	url = serve(t, f, func(l *limits) { l.again = 0 })
	version(t, url)
	version(t, url)
	want("after an hour", 1, 1)
	f.set(func() { f.check = func(context.Context) error { return errors.New("a rule is missing") } })
	if status, body := scan(t, url); status != 503 || !strings.Contains(body, "a rule is missing") {
		t.Errorf("the check fails: %d %s", status, body)
	}
}

// ClamAV can load other signatures between the test and the scan, and right after a scan.
func TestSignaturesThatChangeDuringAScan(t *testing.T) {
	for name, failure := range map[string]error{"they work": nil, "a rule is missing": errors.New("a rule is missing")} {
		f := &fake{}
		f.test = func(context.Context) error {
			if f.signatures.Load() > 0 {
				time.Sleep(50 * time.Millisecond) // longer than the limit for an answer: the result must not be lost because of it
				return failure
			}
			return nil
		}
		f.scan = func(_ context.Context, file io.Reader) (scanner.Result, error) {
			f.signatures.Add(1)
			n, err := io.Copy(io.Discard, file)
			return scanner.Result{Verdict: "CLEAN", Bytes: n}, err
		}
		url := serve(t, f, func(l *limits) { l.answer = 20 * time.Millisecond })
		version(t, url)
		status, body := scan(t, url)
		if failure == nil && status != 200 || failure != nil && (status != 503 || !strings.Contains(body, failure.Error())) {
			t.Errorf("%s: %d %s", name, status, body)
		}
	}
}

// On a slow computer, the test takes longer than the worker waits.
func TestASlowTestIsNotStartedAgain(t *testing.T) {
	end := make(chan struct{})
	f := &fake{test: func(ctx context.Context) error {
		select {
		case <-end:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}}
	url := serve(t, f, func(l *limits) { l.answer = 20 * time.Millisecond })
	for range 3 {
		if status, body := version(t, url); status != 503 || !strings.Contains(body, "its test is not finished") {
			t.Errorf("%d %s", status, body)
		}
	}
	close(end)
	status := 0
	for range 100 {
		if status, _ = version(t, url); status == 200 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if status != 200 || f.tests.Load() != 1 {
		t.Errorf("%d after %d tests", status, f.tests.Load())
	}
}

// The worker closes the connection when it does not need the result any more. The scan ends then, and ClamAV is not the reason.
func TestAWorkerThatGoesAway(t *testing.T) {
	ended := make(chan error, 1)
	f := &fake{scan: func(ctx context.Context, file io.Reader) (scanner.Result, error) {
		_, err := io.Copy(io.Discard, file)
		if err == nil {
			<-ctx.Done()
			err = ctx.Err()
		}
		ended <- err
		return scanner.Result{}, err
	}}
	url := serve(t, f)
	version(t, url)
	for name, sent := range map[string]string{"in the middle of the file": "a f", "during the scan": "a file"} {
		conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", strings.TrimPrefix(url, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(conn, "POST /v1/scan HTTP/1.1\r\nHost: x\r\nContent-Length: 6\r\n\r\n"+sent)
		time.Sleep(50 * time.Millisecond)
		_ = conn.Close()
		select {
		case err := <-ended:
			if err == nil {
				t.Errorf("%s: no error", name)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: the scan goes on", name)
		}
	}
	time.Sleep(50 * time.Millisecond)
	version(t, url)
	if f.tests.Load() != 1 {
		t.Errorf("%d tests", f.tests.Load())
	}
}

// The version stays the same if packstation.yar is missing after ClamAV has loaded its signatures again.
func TestAReloadWithoutANewVersion(t *testing.T) {
	missing := errors.New("copy packstation.yar to its signatures")
	for name, during := range map[string]bool{"between two scans": false, "during a scan": true} {
		f := &fake{reloads: &atomic.Int64{}}
		url := serve(t, f)
		if status, _ := scan(t, url); status != 200 {
			t.Fatalf("before it: %d", status)
		}
		f.set(func() { f.test = func(context.Context) error { return missing } })
		if during {
			f.set(func() {
				f.scan = func(_ context.Context, file io.Reader) (scanner.Result, error) {
					f.reloads.Add(1)
					n, err := io.Copy(io.Discard, file)
					return scanner.Result{Verdict: "CLEAN", Bytes: n}, err
				}
			})
		} else {
			f.reloads.Add(1)
		}
		if status, body := scan(t, url); status != 503 || !strings.Contains(body, missing.Error()) {
			t.Errorf("%s: %d %s", name, status, body)
		}
	}
}

// ClamAV answers nothing while it waits for another scan to load new signatures.
func TestAClamAVThatDoesNotSayItsVersionAfterAScan(t *testing.T) {
	for name, reloads := range map[string]*atomic.Int64{"it has loaded none": {}, "the service cannot see it": nil} {
		f := &fake{reloads: reloads}
		f.scan = func(_ context.Context, file io.Reader) (scanner.Result, error) {
			f.set(func() { f.version = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() } })
			n, err := io.Copy(io.Discard, file)
			return scanner.Result{Verdict: "CLEAN", Bytes: n}, err
		}
		want := 503
		if reloads != nil {
			want = 200 // at once
		}
		url := serve(t, f, func(l *limits) { l.load = 50 * time.Millisecond })
		if status, body := scan(t, url); status != want {
			t.Errorf("%s: %d %s, want %d", name, status, body, want)
		}
	}
}

// Two scans at the same time: the first one ends before the new signatures, the second one can have used them.
func TestTwoScansWithNewSignaturesBetweenThem(t *testing.T) {
	f := &fake{reloads: &atomic.Int64{}}
	url := serve(t, f)
	version(t, url)
	first, second := make(chan struct{}), make(chan struct{})
	var n atomic.Int64
	f.set(func() {
		f.scan = func(_ context.Context, file io.Reader) (scanner.Result, error) {
			size, err := io.Copy(io.Discard, file)
			if n.Add(1) == 1 {
				close(first)
				<-second
			}
			return scanner.Result{Verdict: "CLEAN", Bytes: size}, err
		}
	})
	long := make(chan int)
	go func() { status, _ := scan(t, url); long <- status }()
	<-first
	if status, _ := scan(t, url); status != 200 || f.tests.Load() != 1 {
		t.Errorf("before the reload: %d after %d tests", status, f.tests.Load())
	}
	f.signatures.Add(1)
	f.reloads.Add(1)
	close(second)
	if status := <-long; status != 200 || f.tests.Load() != 2 {
		t.Errorf("after the reload: %d after %d tests", status, f.tests.Load())
	}
}

func TestAReloadDuringATest(t *testing.T) {
	f := &fake{reloads: &atomic.Int64{}}
	f.test = func(context.Context) error { f.reloads.Add(1); return nil }
	url := serve(t, f)
	version(t, url)
	f.set(func() { f.test = nil })
	for range 2 {
		if status, _ := scan(t, url); status != 200 || f.tests.Load() != 2 {
			t.Errorf("%d after %d tests, want 2", status, f.tests.Load())
		}
	}
}

// A test sees only the last signatures. The scan can have used the ones before, also if another request has tested the last ones.
func TestTwoReloadsDuringAScan(t *testing.T) {
	for _, c := range []struct {
		reloads      int64
		testedBefore bool
		want         int
	}{{1, false, 200}, {1, true, 200}, {2, false, 503}, {2, true, 503}} {
		f := &fake{reloads: &atomic.Int64{}}
		url := serve(t, f)
		version(t, url)
		f.set(func() {
			f.scan = func(_ context.Context, file io.Reader) (scanner.Result, error) {
				n, err := io.Copy(io.Discard, file)
				f.reloads.Add(c.reloads)
				if c.testedBefore {
					version(t, url)
				}
				return scanner.Result{Verdict: "CLEAN", Bytes: n}, err
			}
		})
		if status, body := scan(t, url); status != c.want {
			t.Errorf("%+v: %d %s", c, status, body)
		}
	}
}

// The reason can be a full disk, and the scan that runs meanwhile can have met it too.
func TestAFailureDuringAScan(t *testing.T) {
	for _, fails := range []string{"a test", "another scan"} {
		f := &fake{reloads: &atomic.Int64{}}
		url := serve(t, f, func(l *limits) { l.again = 0 })
		version(t, url)
		started, end := make(chan struct{}), make(chan struct{})
		var n atomic.Int64
		full := errors.New("no space left on device")
		f.set(func() {
			f.scan = func(_ context.Context, file io.Reader) (scanner.Result, error) {
				size, err := io.Copy(io.Discard, file)
				if n.Add(1) > 1 {
					return scanner.Result{}, full
				}
				close(started)
				<-end
				return scanner.Result{Verdict: "CLEAN", Bytes: size}, err
			}
		})
		long := make(chan int)
		go func() { status, _ := scan(t, url); long <- status }()
		<-started
		if fails == "a test" {
			f.set(func() { f.check = func(context.Context) error { return full } })
			if status, _ := version(t, url); status != 503 {
				t.Errorf("the version after a failed test: %d", status)
			}
		} else if status, _ := scan(t, url); status != 500 {
			t.Errorf("the other scan: %d", status)
		}
		close(end)
		if status := <-long; status != 503 {
			t.Errorf("%s fails during a scan: %d", fails, status)
		}
	}
}
