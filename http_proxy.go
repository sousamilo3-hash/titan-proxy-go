
package main

import (
	"crypto/subtle"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"
)

func startHTTPProxy(config *tls.Config) {
	user := os.Getenv("PROXY_USER")
	pass := os.Getenv("PROXY_PASSWORD")

	if user == "" || pass == "" {
		log.Println("HTTP Proxy desativado: configure credenciais")
		return
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "Metodo nao permitido", 405)
			return
		}

		auth := &http.Request{
			Header: http.Header{
				"Authorization": []string{
					r.Header.Get("Proxy-Authorization"),
				},
			},
		}

		u, p, ok := auth.BasicAuth()

		if !ok ||
			subtle.ConstantTimeCompare([]byte(u), []byte(user)) != 1 ||
			subtle.ConstantTimeCompare([]byte(p), []byte(pass)) != 1 {

			w.Header().Set(
				"Proxy-Authenticate",
				`Basic realm="Titan Proxy"`,
			)
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}

		if r.Host != sshServer {
			http.Error(w, "Destino nao permitido", 403)
			return
		}

		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "Servidor ocupado", 503)
			return
		}

		server, err := net.DialTimeout(
			"tcp", sshServer, 10*time.Second,
		)

		if err != nil {
			http.Error(w, "SSH indisponivel", 502)
			return
		}

		defer server.Close()

		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "Conexao indisponivel", 500)
			return
		}

		client, buffer, err := hijacker.Hijack()
		if err != nil {
			return
		}

		defer client.Close()

		deadline := time.Now().Add(12 * time.Hour)
		client.SetDeadline(deadline)
		server.SetDeadline(deadline)

		_, err = buffer.WriteString(
			"HTTP/1.1 200 Connection Established\r\n\r\n",
		)

		if err != nil {
			return
		}

		if err := buffer.Flush(); err != nil {
			return
		}

		done := make(chan struct{})

		go func() {
			io.Copy(server, buffer)
			server.Close()
			close(done)
		}()

		io.Copy(client, server)

		client.Close()
		server.Close()
		<-done
	})

	httpServer := &http.Server{
		Addr:              ":8444",
		Handler:           handler,
		TLSConfig:         config.Clone(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8192,
	}

	listener, err := tls.Listen(
		"tcp", ":8444", config.Clone(),
	)

	if err != nil {
		log.Println("Erro HTTP Proxy:", err)
		return
	}

	log.Println("TITAN HTTP CONNECT ativo na porta 8444")

	if err := httpServer.Serve(listener); err != nil {
		log.Println("HTTP Proxy:", err)
	}
}
