package scanner
import ("testing";"encoding/binary")
func TestStandardLLCFraming(t *testing.T){
 for _,vlan:=range []int{-1,100}{
  iface,cfg,src,dst:=benchmarkStandardConfig()
  cfg.UseLLC=true;cfg.VlanID=vlan
  p,err:=newStandardPacketBuilder(nil,iface,cfg).serialize(src,dst)
  if err!=nil{t.Fatal(err)}
  off:=14;if vlan>=0{off+=4}
  if got:=binary.BigEndian.Uint16(p[off-2:off]);got!=36{t.Fatalf("vlan=%d length=%d",vlan,got)}
  if got:=parseARPPacket(p);got!=off+8{t.Fatalf("vlan=%d offset=%d",vlan,got)}
 }
}
func TestRequestedARPAddressLengths(t *testing.T){
 iface,cfg,src,dst:=benchmarkStandardConfig();cfg.ArpHardwareLen=7;cfg.ArpProtocolLen=5
 p,err:=newStandardPacketBuilder(nil,iface,cfg).serialize(src,dst)
 if err!=nil{t.Fatal(err)}
 if p[18]!=7||p[19]!=5{t.Fatal("length overrides lost")}
}
