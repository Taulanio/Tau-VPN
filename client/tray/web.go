package main

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"time"
)

//go:embed web
var webFS embed.FS

type webServer struct {
	cfg   config
	m     *monitor
	token string
}

func newWeb(c config, m *monitor, token string) *webServer {
	return &webServer{cfg: c, m: m, token: token}
}

func (w *webServer) run() error {
	static, err := fs.Sub(webFS, "web")
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(static))
	mux.HandleFunc("GET /api/state", w.api(func(*http.Request) (any, error) { return w.m.state(), nil }))
	mux.HandleFunc("GET /api/servers", w.api(func(*http.Request) (any, error) { return w.m.serversRaw(), nil }))
	mux.HandleFunc("GET /api/connections", w.api(func(*http.Request) (any, error) { return w.m.connections() }))
	mux.HandleFunc("POST /api/select", w.api(func(r *http.Request) (any, error) {
		var b struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			return nil, err
		}
		return okResult(w.m.selectChannel(b.Name))
	}))
	mux.HandleFunc("POST /api/check", w.api(func(*http.Request) (any, error) { return w.m.checkGroup() }))
	mux.HandleFunc("POST /api/reload", w.api(func(*http.Request) (any, error) { return okResult(w.m.reload()) }))
	mux.HandleFunc("POST /api/close-all", w.api(func(*http.Request) (any, error) { return okResult(w.m.closeAll()) }))
	mux.HandleFunc("POST /api/exit", w.api(func(*http.Request) (any, error) { return w.m.checkExit() }))
	srv := &http.Server{
		Addr:              w.cfg.listen,
		Handler:           w.guard(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	return srv.ListenAndServe()
}

func okResult(err error) (any, error) {
	if err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, nil
}

// guard — общие защиты: точный Host (от подмены DNS), строгая CSP, запрет встраивания.
func (w *webServer) guard(h http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Host != w.cfg.listen {
			http.Error(rw, "неверный Host", http.StatusMisdirectedRequest)
			return
		}
		hd := rw.Header()
		hd.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; "+
			"img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cross-Origin-Resource-Policy", "same-origin")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.ServeHTTP(rw, r)
	})
}

// api — запросы панели: токен сессии в своём заголовке (чужой сайт не может его поставить без CORS,
// а CORS мы не разрешаем), Origin и Sec-Fetch-Site — только свои.
func (w *webServer) api(fn func(*http.Request) (any, error)) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Cache-Control", "no-store")
		if o := r.Header.Get("Origin"); o != "" && o != "http://"+w.cfg.listen {
			writeJSON(rw, http.StatusForbidden, map[string]string{"error": "чужой Origin"})
			return
		}
		if s := r.Header.Get("Sec-Fetch-Site"); s != "" && s != "same-origin" {
			writeJSON(rw, http.StatusForbidden, map[string]string{"error": "запрос не со страницы панели"})
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Tunnel-Token")), []byte(w.token)) != 1 {
			writeJSON(rw, http.StatusUnauthorized, map[string]string{"error": "нет токена: откройте панель из значка в трее"})
			return
		}
		r.Body = http.MaxBytesReader(rw, r.Body, 4096)
		v, err := fn(r)
		if err != nil {
			writeJSON(rw, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(rw, http.StatusOK, v)
	}
}

func writeJSON(rw http.ResponseWriter, code int, v any) {
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	rw.WriteHeader(code)
	_ = json.NewEncoder(rw).Encode(v)
}
