// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package server serves the web page and answers its requests: it checks and runs scenarios,
// reports the state at a step of a run and gives the source files that a trace points to. Its
// answers are JSON, the errors too, except the page and the source files.
package server

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/cilium/tools/dptrace/internal/check"
	"github.com/cilium/cilium/tools/dptrace/internal/inspect"
	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
	"github.com/cilium/cilium/tools/dptrace/internal/sim"
)

const (
	maxBody  = 4 << 20 // bytes of a scenario
	maxInsns = 100_000 // instructions of a run, which is about 10 MB of trace

	plainText = "text/plain; charset=utf-8"
	jsonType  = "application/json"
)

//go:embed web
var webFiles embed.FS

// Server keeps nothing between requests: each one loads the objects again.
type Server struct {
	prep    sim.Preparer
	sources fs.FS
}

// New returns a server that loads objects with prep and gives the files of sources.
func New(prep sim.Preparer, sources fs.FS) *Server {
	return &Server{prep: prep, sources: sources}
}

// Serve answers the requests that arrive on ln until it fails.
func (s *Server) Serve(ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      time.Minute,
		IdleTimeout:       time.Minute,
	}
	return srv.Serve(ln)
}

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	route(mux, http.MethodPost, "/api/check", s.serveCheck)
	route(mux, http.MethodPost, "/api/run", s.serveRun)
	route(mux, http.MethodPost, "/api/state", s.serveState)
	route(mux, http.MethodGet, "/api/source", s.serveSource)
	servePages(mux)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fail(w, http.StatusNotFound, "not found")
	})
	return guard(mux)
}

// route serves path with h for method, and answers a request of any other method with a 405.
func route(mux *http.ServeMux, method, path string, h http.HandlerFunc) {
	allow := method
	if method == http.MethodGet {
		allow += ", " + http.MethodHead
	}

	mux.HandleFunc(method+" "+path, h)
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", allow)
		fail(w, http.StatusMethodNotAllowed, "method not allowed")
	})
}

// servePages serves each file of web/ at its own name, and index.html at /.
func servePages(mux *http.ServeMux) {
	err := fs.WalkDir(webFiles, "web", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		name := strings.TrimPrefix(path, "web/")
		pattern := "/" + name
		if name == "index.html" {
			pattern = "/{$}"
		}
		route(mux, http.MethodGet, pattern, servePage(name))
		return nil
	})
	if err != nil {
		panic(err) // the files are embedded: they cannot fail to list
	}
}

func servePage(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, webFiles, "web/"+name)
	}
}

// guard refuses what another web page makes the browser send here: a request whose Host or Origin
// is not the address the server listens on, or localhost with its port. It also keeps the page to
// its own files.
func guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		if !ownHost(r) {
			fail(w, http.StatusForbidden, "unexpected Host: "+r.Host)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
			fail(w, http.StatusForbidden, "unexpected Origin: "+origin)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func ownHost(r *http.Request) bool {
	local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return false
	}
	_, port, err := net.SplitHostPort(local.String())
	if err != nil {
		return false
	}

	host := strings.ToLower(r.Host)
	return host == local.String() || host == net.JoinHostPort("localhost", port)
}

func (s *Server) serveCheck(w http.ResponseWriter, r *http.Request) {
	sc, ok := readScenario(w, r)
	if !ok {
		return
	}
	g, err := s.prep.Graph(sc)
	if err != nil {
		badRequest(w, err)
		return
	}
	replyJSON(w, check.Run(sc.Kernel, g))
}

// serveRun answers with the trace, which holds the error when the run stopped early.
func (s *Server) serveRun(w http.ResponseWriter, r *http.Request) {
	sc, ok := readScenario(w, r)
	if !ok {
		return
	}
	opts := sim.Options{MaxInsns: maxInsns, Sources: s.sources}
	tr, err := sim.Run(r.Context(), s.prep, sc, opts)
	if err != nil {
		badRequest(w, err)
		return
	}
	replyJSON(w, tr)
}

// serveState answers with the report of the step in the query: what it changed, and the parts of
// the state that the query asks for. The report holds the error when the run stopped early.
func (s *Server) serveState(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	step, err := strconv.Atoi(query.Get("step"))
	if err != nil {
		badRequest(w, fmt.Errorf("step: want the number of a step, not %q", query.Get("step")))
		return
	}
	parts, err := inspect.Parse(query.Get("output"))
	if err != nil {
		badRequest(w, fmt.Errorf("output: %w", err))
		return
	}
	sc, ok := readScenario(w, r)
	if !ok {
		return
	}

	opts := sim.Options{MaxInsns: maxInsns, Sources: s.sources}
	_, report, err := sim.Inspect(r.Context(), s.prep, sc, opts, step, parts)
	if err != nil {
		badRequest(w, err)
		return
	}
	replyJSON(w, report)
}

func (s *Server) serveSource(w http.ResponseWriter, r *http.Request) {
	data, err := fs.ReadFile(s.sources, r.URL.Query().Get("file"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		fail(w, http.StatusNotFound, "no such file")
	case err != nil:
		fail(w, http.StatusBadRequest, "cannot read the file")
	default:
		reply(w, plainText, data)
	}
}

// readScenario parses the scenario in the body of the request. When it cannot, it answers with the
// reason and returns false.
func readScenario(w http.ResponseWriter, r *http.Request) (*scenario.Scenario, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if _, tooBig := errors.AsType[*http.MaxBytesError](err); tooBig {
		fail(w, http.StatusRequestEntityTooLarge, err.Error())
		return nil, false
	}
	if err != nil {
		badRequest(w, err)
		return nil, false
	}

	sc, err := scenario.Parse(body)
	if err != nil {
		badRequest(w, err)
		return nil, false
	}
	return sc, true
}

func badRequest(w http.ResponseWriter, err error) {
	fail(w, http.StatusBadRequest, err.Error())
}

// fail answers with the status and the reason, as {"error": reason}.
func fail(w http.ResponseWriter, status int, reason string) {
	body, _ := json.Marshal(struct {
		Error string `json:"error"`
	}{reason})
	w.Header().Set("Content-Type", jsonType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	w.Write(body)
}

func replyJSON(w http.ResponseWriter, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	reply(w, jsonType, body)
}

func reply(w http.ResponseWriter, contentType string, body []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Write(body)
}
