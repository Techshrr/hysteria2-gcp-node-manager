// Disposable local TLS fixture for isolated hosted lifecycle acceptance.
// No external listener, requests, dependencies or production certificate.
package main

import (
    "crypto/tls"
    "log"
    "net"
    "net/http"
    "os"
    "time"
)

func main() {
    if len(os.Args) != 4 {
        log.Fatal("usage: fixture 127.0.0.1:port certificate key")
    }
    host, _, err := net.SplitHostPort(os.Args[1])
    if err != nil || host != "127.0.0.1" {
        log.Fatal("loopback only")
    }
    server := &http.Server{
        Addr: os.Args[1],
        TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13},
        ReadHeaderTimeout: 5 * time.Second,
        IdleTimeout: 15 * time.Second,
        Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            w.Header().Set("Content-Type", "text/plain")
            _, _ = w.Write([]byte("isolated TLS fixture"))
        }),
    }
    log.Fatal(server.ListenAndServeTLS(os.Args[2], os.Args[3]))
}
