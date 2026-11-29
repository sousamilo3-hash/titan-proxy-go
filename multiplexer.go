
package main

import (
	"crypto/tls"
	"log"
	"net"
	"time"
)

type ProxyProtocol int

const (
	ProtocolSSH ProxyProtocol = iota
	ProtocolHTTP
	ProtocolUnknown
)

func detectProtocol(conn *tls.Conn) (ProxyProtocol, error) {
	conn.SetDeadline(time.Now().Add(15 * time.Second))

	if err := conn.Handshake(); err != nil {
		return ProtocolUnknown, err
	}

	conn.SetDeadline(time.Time{})

	switch conn.ConnectionState().NegotiatedProtocol {
	case "http/1.1":
		return ProtocolHTTP, nil

	case "ssh", "":
		return ProtocolSSH, nil

	default:
		return ProtocolUnknown, nil
	}
}

func multiplexConnection(client net.Conn) {
	conn, ok := client.(*tls.Conn)

	if !ok {
		client.Close()
		<-slots
		return
	}

	protocol, err := detectProtocol(conn)

	if err != nil {
		log.Println("[TITAN] Erro TLS:", err)
		conn.Close()
		<-slots
		return
	}

	switch protocol {
	case ProtocolSSH:
		log.Println("[TITAN] Protocolo SSH/TLS")
		handleConnection(conn)

	case ProtocolHTTP:
		log.Println("[TITAN] HTTP ainda nao integrado")
		conn.Close()
		<-slots

	default:
		log.Println("[TITAN] Protocolo desconhecido")
		conn.Close()
		<-slots
	}
}
