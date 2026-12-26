// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// Package server serves the web page and answers its requests: it checks and runs scenarios and
// gives the source files that a trace points to.
package server

import (
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/cilium/cilium/tools/dptrace/internal/check"
	"github.com/cilium/cilium/tools/dptrace/internal/render"
	"github.com/cilium/cilium/tools/dptrace/internal/scenario"
	"github.com/cilium/cilium/tools/dptrace/internal/sim"
)

const (
	maxBody  = 4 << 20 // bytes of a scenario
	maxInsns = 100_000 // instructions of a run, which is a few MB of trace

	plainText = "text/plain; charset=utf-8"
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
	mux.HandleFunc("POST /api/check", s.serveCheck)
	mux.HandleFunc("POST /api/run", s.serveRun)
	mux.HandleFunc("GET /api/source", s.serveSource)
	mux.HandleFunc("GET /{$}", servePage("index.html"))
	mux.HandleFunc("GET /app.js", servePage("app.js"))
	mux.HandleFunc("GET /style.css", servePage("style.css"))
	return guard(mux)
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
			http.Error(w, "unexpected Host: "+r.Host, http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
			http.Error(w, "unexpected Origin: "+origin, http.StatusForbidden)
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
	reply(w, plainText, []byte(render.Check(check.Run(sc.Kernel, g))))
}

// serveRun answers with the trace, which holds the error when the run stopped early.
func (s *Server) serveRun(w http.ResponseWriter, r *http.Request) {
	sc, ok := readScenario(w, r)
	if !ok {
		return
	}
	tr, err := sim.Run(r.Context(), s.prep, sc, sim.Options{MaxInsns: maxInsns})
	if err != nil {
		badRequest(w, err)
		return
	}
	out, err := json.Marshal(tr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	reply(w, "application/json", out)
}

func (s *Server) serveSource(w http.ResponseWriter, r *http.Request) {
	data, err := fs.ReadFile(s.sources, r.URL.Query().Get("file"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		http.Error(w, "no such file", http.StatusNotFound)
	case err != nil:
		http.Error(w, "cannot read the file", http.StatusBadRequest)
	default:
		reply(w, plainText, data)
	}
}

// readScenario parses the scenario in the body of the request. When it cannot, it answers with the
// reason and returns false.
func readScenario(w http.ResponseWriter, r *http.Request) (*scenario.Scenario, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if _, tooBig := errors.AsType[*http.MaxBytesError](err); tooBig {
		http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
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
	http.Error(w, err.Error(), http.StatusBadRequest)
}

func reply(w http.ResponseWriter, contentType string, body []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Write(body)
}
