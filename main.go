// Command scanner-clamav is ClamAV as a scanner for Packstation, see README.md.
package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/packstation/scanner-clamav/internal/clamav"
	"github.com/packstation/scanner-clamav/internal/service"
)

// Version is set by the build.
var Version = "dev"

const usage = `Usage:
  scanner-clamav install DIRECTORY    write this program and the files for ClamAV to a directory
  scanner-clamav serve [COMMAND...]   answer the requests of a worker. With a command, start clamd with it first, and end with it.
  scanner-clamav version

CLAMD_ADDRESS  where clamd listens, for example tcp://127.0.0.1:3310 (default: unix:///var/log/clamav/clamd.sock)
PORT           where this program listens (default: 8000)
`

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	args := append(os.Args[1:], "")
	var err error
	switch {
	case args[0] == "install" && len(args) == 3:
		err = install(args[1])
	case args[0] == "serve":
		err = serve(os.Args[2:])
	case args[0] == "version" && len(args) == 2:
		fmt.Println(Version)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(err)
	}
}

// output passes the output of clamd on, and counts how often it has loaded signatures again.
type output struct {
	in      *os.File // clamd writes here
	n       atomic.Int64
	one     sync.Mutex
	arrived chan struct{}
}

func newOutput(to io.Writer) (*output, error) {
	from, in, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	o := &output{in: in, arrived: make(chan struct{})}
	go o.read(from, to)
	return o, nil
}

func (o *output) read(from io.Reader, to io.Writer) {
	in := bufio.NewReader(from)
	var line []byte
	for {
		c, err := in.ReadByte()
		switch {
		case err != nil:
			return
		case c == 0:
			o.arrived <- struct{}{}
			continue
		}
		if line = append(line, c); c != '\n' && len(line) < 4096 {
			continue
		}
		if bytes.Contains(line, []byte("Database correctly reloaded")) {
			o.n.Add(1)
		}
		_, _ = to.Write(line)
		line = line[:0]
	}
}

// reloads sends a zero byte the same way and waits for it. So it counts all that clamd wrote before, also if the result of a
// scan was faster than the line about the signatures.
func (o *output) reloads() int64 {
	o.one.Lock()
	defer o.one.Unlock()
	if _, err := o.in.Write([]byte{0}); err == nil {
		<-o.arrived
	}
	return o.n.Load()
}

// serve ends when it gets a signal, or when clamd ends. Then the container starts again, with a new test.
func serve(command []string) error {
	engine, err := clamav.New(cmp.Or(os.Getenv("CLAMD_ADDRESS"), "unix:///var/log/clamav/clamd.sock"))
	if err != nil {
		return fmt.Errorf("CLAMD_ADDRESS: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	ended := make(chan error, 2)
	scanner := service.New(engine)
	if len(command) > 0 {
		clamd := exec.CommandContext(ctx, command[0], command[1:]...) // #nosec G204 G702 -- the command line of this program
		clamd.Cancel = func() error { return clamd.Process.Signal(syscall.SIGTERM) }
		out, err := newOutput(os.Stdout)
		if err != nil {
			return err
		}
		scanner.Reloads = out.reloads
		clamd.Stdout, clamd.Stderr = out.in, os.Stderr
		clamd.Env = append(os.Environ(), "TZ=UTC") // it gives the time of its signatures without a time zone
		if err := clamd.Start(); err != nil {
			return err
		}
		go func() {
			err := cmp.Or(clamd.Wait(), errors.New("exit status 0"))
			out.reloads() // its last lines
			ended <- fmt.Errorf("clamd has ended: %w", err)
		}()
	}
	server := &http.Server{Addr: ":" + cmp.Or(os.Getenv("PORT"), "8000"), Handler: scanner.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() { ended <- server.ListenAndServe() }()
	log.Printf("scanner-clamav %s listens on %s", Version, server.Addr)

	select {
	case <-ctx.Done():
		if len(command) > 0 {
			<-ended //nolint:errcheck // clamd ends because of the signal. Without waiting, the container would kill it.
		}
		err = nil
	case err = <-ended:
	}
	// Open requests get their end first: the worker sees then if ClamAV had all of a file.
	closing, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = server.Shutdown(closing)
	return err
}
