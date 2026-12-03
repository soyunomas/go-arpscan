package scanner

import (
 "context"
 "testing"
 "time"
)

func TestEmitResultCancellation(t *testing.T) {
 ctx, cancel := context.WithCancel(context.Background())
 ch := make(chan ScanResult)
 cancel()
 if emitResult(ctx, ch, ScanResult{}) { t.Fatal("published to abandoned consumer") }
}

func TestValidARPLayout(t *testing.T) {
 data := make([]byte, 42)
 data[15], data[16], data[18], data[19] = 1, 8, 6, 4
 if !validARPLayout(data,14) { t.Fatal("valid layout rejected") }
 data[18] = 7
 if validARPLayout(data,14) { t.Fatal("invalid hlen accepted") }
 if validARPLayout(data[:40],14) { t.Fatal("truncated packet accepted") }
}
