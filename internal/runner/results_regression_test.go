package runner

import (
 "testing"
 "go-arpscan/internal/scanner"
)

func TestCountsAndDuplicateConflicts(t *testing.T) {
 for _,ignore := range []bool{false,true} {
  ch:=make(chan scanner.ScanResult,5)
  for _,p:=range [][2]string{{"10.0.0.1","00:00:00:00:00:01"},{"10.0.0.1","00:00:00:00:00:02"},{"10.0.0.1","00:00:00:00:00:02"},{"10.0.0.2","00:00:00:00:00:01"}} { ch<-scanner.ScanResult{IP:p[0],MAC:p[1]} }
  close(ch)
  var results []scanner.ScanResult
  s:=processResults(ch,ignore,0,func(r scanner.ScanResult){results=append(results,r)})
  if s.Counts.DevicesFound!=2||s.Counts.RespondingIPs!=2||s.Counts.ConflictingIPs!=1||len(s.ConflictSummaries)!=1||len(s.MultiIPSummaries)!=1{t.Fatalf("bad counts: %+v",s)}
  if ignore { if len(results)!=3 {t.Fatalf("duplicate retained: %v",results)} } else if len(results)!=4||results[2].Status!="(DUPLICATE)"{t.Fatalf("duplicate misclassified: %v",results)}
 }
 ch:=make(chan scanner.ScanResult);close(ch)
 if got:=processResults(ch,false,0,func(scanner.ScanResult){}).Counts.DevicesFound;got!=0{t.Fatalf("empty scan: %d",got)}
}
