package oui
import("testing";"os";"path/filepath")
func TestChangedTextInvalidatesBinary(t *testing.T){
 dir:=t.TempDir();p:=filepath.Join(dir,"oui.txt")
 if err:=os.WriteFile(p,[]byte("00-11-22 (hex) New Vendor\n"),0644);err!=nil{t.Fatal(err)}
 if err:=BuildBinFile(p+".bin",map[string]string{"001122":"Old Vendor"});err!=nil{t.Fatal(err)}
 db,err:=NewVendorDB(p,"","",0);if err!=nil{t.Fatal(err)}
 if got:=db.Lookup("00:11:22:33:44:55");got!="New Vendor"{t.Fatalf("stale vendor: %s",got)}
}
