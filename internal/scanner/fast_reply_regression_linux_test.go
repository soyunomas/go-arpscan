//go:build linux

package scanner

import (
 "context"
 "testing"
 "time"
)

func TestFastReplyPreservesDuplicatesAndConflicts(t *testing.T) {
 packet := make([]byte, 42)
 packet[12], packet[13] = 8, 6
 packet[15], packet[16], packet[18], packet[19], packet[21] = 1, 8, 6, 4, 2
 packet[22], packet[28], packet[31] = 2, 10, 2
 targets := []fastTarget{{ipBE: 0x0a000002, sentNs:time.Now().UnixNano()}}
 index := map[uint32]int{0x0a000002:0}
 pending := int64(1)
 out := make(chan ScanResult, 3)
 own := [6]byte{4}
 for i:=0;i<3;i++ {
  if i==2 { packet[27]=1 }
  processARPReply(context.Background(),packet,&own,targets,index,&pending,&Config{},out)
 }
 if pending!=0 || len(out)!=3 { t.Fatalf("pending=%d results=%d",pending,len(out)) }
 a,b,c:=<-out,<-out,<-out
 if a.MAC!=b.MAC || a.MAC==c.MAC { t.Fatal("duplicate/conflict information lost") }
}
