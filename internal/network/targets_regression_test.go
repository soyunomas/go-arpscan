package network
import ("testing";"net";"reflect")
func TestTargetBoundsAndOrder(t *testing.T){
 for _,s:=range []string{"0.0.0.0/0","::/0","::1","10.0.0.0:255.0.255.0","10.0.0.0-10.255.255.255","255.255.255.255-0.0.0.0"}{if _,err:=ResolveTargets([]string{s},true,false);err==nil{t.Errorf("accepted %s",s)}}
 got,err:=ResolveTargets([]string{"255.255.255.254/31","10.0.0.2","10.0.0.1","10.0.0.2"},true,false)
 want:=[]net.IP{net.IPv4(10,0,0,1),net.IPv4(10,0,0,2),net.IPv4(255,255,255,254),net.IPv4(255,255,255,255)}
 if err!=nil||!reflect.DeepEqual(got,want){t.Fatalf("got %v, %v",got,err)}
}
