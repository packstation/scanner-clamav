// Package service is ClamAV behind api/scanner.yaml. It answers 503 until ClamAV has passed its test, so that a file which
// ClamAV cannot read never counts as clean.
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/packstation/scanner-clamav/internal/scanner"
)

// limits are the times of a service. The tests use shorter ones.
type limits struct {
	answer time.Duration // for the version, with the test. The worker waits 2 minutes, and then it takes the scanner for hanging.
	load   time.Duration // ClamAV does not answer while it loads signatures. That took 40 seconds on a busy computer.
	again  time.Duration // from one check of a ClamAV that works to the next. A check costs almost nothing.
	pause  time.Duration // after a failed test. A test costs as much as a large file.
}

func normal() limits { return limits{100 * time.Second, 10 * time.Minute, time.Hour, time.Minute} }

// Engine is ClamAV.
type Engine interface {
	Version(ctx context.Context) (scanner.Version, error)
	Test(ctx context.Context) error
	Check(ctx context.Context) error // the part of Test that is quick
	Scan(ctx context.Context, file io.Reader, size int64) (scanner.Result, error)
}

// Service answers the two requests.
type Service struct {
	engine Engine
	limits limits

	// Reloads counts how often ClamAV has loaded signatures since its start. It is nil if this program does not see that,
	// because it has not started ClamAV.
	Reloads func() int64

	turn      chan struct{} // for the fields below
	tested    string        // the versions of ClamAV and its signatures in the last successful test
	checked   time.Time
	failure   error // of the last test
	nextTest  time.Time
	loads     atomic.Int64 // the value of reloads then. A scan reads it without its turn.
	doubts    atomic.Int64 // failed tests, and scans that failed because of ClamAV
	testAgain atomic.Bool  // a scan has failed, for example because the disk is full. Then ClamAV can call an archive clean that it could not unpack.
}

// New returns the service for an engine.
func New(e Engine) *Service {
	return &Service{engine: e, limits: normal(), turn: make(chan struct{}, 1)}
}

// Handler returns both requests.
func (s *Service) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /v1/version", s.version)
	m.HandleFunc("POST /v1/scan", s.scan)
	return m
}

var errBusy = errors.New("ClamAV is loading its signatures, or its test is not finished")

// ready returns the version of ClamAV if it has passed its test with it. The test goes on when ctx ends: on a slow computer,
// each request would start it again otherwise.
//
// It runs only for a request, so it takes the place of a scan. Beside the scans, it could wait for a large one in ClamAV, and
// fail because of that.
func (s *Service) ready(ctx context.Context) (scanner.Version, error) {
	select {
	case s.turn <- struct{}{}:
	case <-ctx.Done():
		return scanner.Version{}, errBusy
	}
	type answer struct {
		version scanner.Version
		err     error
	}
	done := make(chan answer, 1)
	go func() {
		v, err := s.look(context.WithoutCancel(ctx))
		<-s.turn
		done <- answer{v, err}
	}()
	select {
	case a := <-done:
		return a.version, a.err
	case <-ctx.Done():
		return scanner.Version{}, errBusy
	}
}

func (s *Service) reloads() int64 {
	if s.Reloads == nil {
		return 0
	}
	return s.Reloads()
}

// look tests ClamAV after a start, with other signatures, after a scan that failed, and in part once an hour.
func (s *Service) look(ctx context.Context) (scanner.Version, error) {
	if s.testAgain.Swap(false) {
		s.tested = ""
	}
	loads := s.reloads() // before the test, so that a reload during the test counts for the next one
	asking, cancel := context.WithTimeout(ctx, s.limits.load)
	defer cancel()
	v, err := s.engine.Version(asking)
	if err != nil { // it can be another one when it is back
		s.tested, s.failure = "", nil
		return v, err
	}
	versions := v.Engine + "/" + v.Signatures
	if s.loads.Load() != loads { // the version stays the same if only our rules have changed
		s.tested = ""
	}
	test := s.engine.Test
	switch {
	case s.tested == versions && time.Since(s.checked) < s.limits.again:
		return v, nil
	case s.tested == versions:
		test = s.engine.Check
	case s.failure != nil && time.Now().Before(s.nextTest):
		return v, s.failure
	}
	start := time.Now()
	if s.failure = test(ctx); s.failure != nil {
		s.doubts.Add(1)
		s.tested, s.nextTest = "", time.Now().Add(s.limits.pause)
		log.Printf("ClamAV %s fails its test, so it gets no files: %v", versions, s.failure)
		return v, s.failure
	}
	if s.tested != versions {
		log.Printf("ClamAV %s works, tested in %v", versions, time.Since(start).Round(time.Millisecond))
	}
	s.tested, s.checked = versions, time.Now()
	s.loads.Store(loads)
	return v, nil
}

func (s *Service) version(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), s.limits.answer)
	defer cancel()
	v, err := s.ready(ctx)
	if err != nil {
		refuse(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	respond(w, struct {
		Engine     string    `json:"engine_version"`
		Signatures string    `json:"signature_version"`
		Time       time.Time `json:"signature_time"`
	}{v.Engine, v.Signatures, v.SignatureTime})
}

type finding struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

func (s *Service) scan(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength < 0 {
		refuse(w, http.StatusLengthRequired, "Content-Length is missing")
		return
	}
	doubts := s.doubts.Load() // before the test
	waiting, cancel := context.WithTimeout(r.Context(), s.limits.answer)
	_, err := s.ready(waiting)
	cancel()
	loads := s.loads.Load() // these signatures are tested
	if err != nil {
		err = &scanner.ConnectionError{Err: err}
	}
	var result scanner.Result
	if err == nil {
		result, err = s.engine.Scan(r.Context(), r.Body, r.ContentLength)
		s.failed(r.Context(), err)
	}
	// ClamAV can have loaded other signatures just before the scan, and they are not tested yet. While it waits for another
	// scan to load them, it does not even say its version. So it is asked only if it has loaded some, or if this program cannot
	// see that. Then look has a limit, and a long one: it also loads them after a scan, and that must not cost the result.
	if err == nil && (s.Reloads == nil || s.reloads() != loads) {
		_, changed := s.ready(r.Context())
		if changed == nil && s.Reloads != nil && s.reloads() != loads+1 { // the scan can have used signatures between the two that were tested
			changed = errors.New("ClamAV has loaded signatures more than once")
		}
		if changed != nil {
			err = &scanner.ConnectionError{Err: fmt.Errorf("the scan does not count: %w", changed)}
		}
	}
	if err == nil && s.doubts.Load() != doubts { // the reason can be gone again, but this scan can have met it
		err = &scanner.ConnectionError{Err: errors.New("the scan does not count: ClamAV has failed meanwhile")}
	}
	// The worker reads the response only after it has sent all of the file.
	if _, lost := io.Copy(io.Discard, r.Body); lost != nil || r.Context().Err() != nil {
		panic(http.ErrAbortHandler) // it has closed the connection
	}

	var broken *scanner.ConnectionError
	var slow *scanner.TimeError
	switch {
	case err == nil:
		respond(w, body(result))
	case errors.As(err, &broken) && broken.Sent: // this file can be the reason. The worker sees that when the connection ends too.
		log.Printf("ClamAV has stopped during the scan of a file with %d bytes: %v", r.ContentLength, err) // #nosec G706 -- a number, and an answer of clamd
		panic(http.ErrAbortHandler)
	case errors.As(err, &broken):
		refuse(w, http.StatusServiceUnavailable, err.Error())
	case errors.As(err, &slow):
		refuse(w, http.StatusGatewayTimeout, err.Error())
	default:
		log.Printf("a scan has failed: %v", err)
		refuse(w, http.StatusInternalServerError, err.Error())
	}
}

// failed remembers that ClamAV has to be tested, unless the file, its size or the worker is the reason.
func (s *Service) failed(ctx context.Context, err error) {
	var input *scanner.InputError
	var slow *scanner.TimeError
	if err != nil && ctx.Err() == nil && !errors.As(err, &input) && !errors.As(err, &slow) {
		s.testAgain.Store(true) // before the count, so that a scan that starts now sees the new count only together with it
		s.doubts.Add(1)
	}
}

// body is a result as in api/scanner.yaml. UNKNOWN has no finding there, so the name that ClamAV gives stands in the gap.
func body(r scanner.Result) any {
	out := struct {
		Verdict  string    `json:"verdict"`
		Bytes    int64     `json:"bytes"`
		Findings []finding `json:"findings,omitempty"`
		Gaps     []string  `json:"coverage_gaps,omitempty"`
	}{Verdict: r.Verdict, Bytes: r.Bytes, Gaps: r.Gaps}
	for _, name := range r.Findings {
		if r.Verdict == scanner.Unknown {
			out.Gaps = []string{r.Gaps[0] + " (" + name + ")"} // ClamAV gives one name and one gap
		} else {
			out.Findings = append(out.Findings, finding{"malware", name})
		}
	}
	return out
}

// refuse says why there is no result. The worker writes the first 200 characters to its log.
func refuse(w http.ResponseWriter, status int, why string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, why) // #nosec G705 -- plain text
}

func respond(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v) // an error means that the worker is not there any more
}
