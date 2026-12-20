package main

import (
	"bufio"
	"log/slog"
	"net"
	"os"
	"time"
)

func handleConnection(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	version, err := r.ReadString('\n')
	if err != nil {
		slog.Warn(err.Error())
		return
	}
	slog.Info("client", "version", version)

	host, port, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		slog.Warn(err.Error())
		return
	}
	slog.Info("new connection", "ip", host, "port", port)
}

func main() {
	ln, err := net.Listen("tcp", "localhost:2222")
	if err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}
	defer ln.Close()
	slog.Info("service started", "address", ln.Addr())

	for {
		conn, err := ln.Accept()
		if err != nil {
			slog.Error(err.Error())
			return
		}
		go handleConnection(conn)
	}
}
