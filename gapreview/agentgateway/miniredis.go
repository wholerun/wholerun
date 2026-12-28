// Host for the unmodified Redis-compatible store used by Envoy ratelimit.
package main

import (
    "os"
    "os/signal"
    "syscall"
    "github.com/alicebob/miniredis/v2"
)

func main() {
    store := miniredis.NewMiniRedis()
    if err := store.StartAddr(os.Args[1]); err != nil { panic(err) }
    defer store.Close()
    stop := make(chan os.Signal, 1)
    signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
    <-stop
}
