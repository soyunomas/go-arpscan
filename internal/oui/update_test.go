package oui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateVendorFilesForcesDownloadAndRebuildsBin(t *testing.T) {
	const ouiBody = `AA-BB-CC   (hex)		Updated Vendor
00-11-22   (hex)		Beta Networks
`
	const iabBody = `00-50-C2   (hex)		IAB Vendor
DDE000-DDEFFF   (base 16)		IAB Vendor
`

	dir := t.TempDir()
	srcOUI := filepath.Join(dir, "src-oui.txt")
	srcIAB := filepath.Join(dir, "src-iab.txt")
	ouiPath := filepath.Join(dir, "oui.txt")
	iabPath := filepath.Join(dir, "iab.txt")
	binPath := ouiPath + ".bin"

	if err := os.WriteFile(srcOUI, []byte(ouiBody), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcIAB, []byte(iabBody), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ouiPath, []byte("AA-BB-CC   (hex)\t\tOld Vendor\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := BuildBinFile(binPath, map[string]string{"AABBCC": "Old Vendor"}); err != nil {
		t.Fatal(err)
	}

	if err := UpdateVendorFiles(ouiPath, iabPath, "file://"+srcOUI, "file://"+srcIAB, 0); err != nil {
		t.Fatalf("UpdateVendorFiles: %v", err)
	}

	raw, err := os.ReadFile(ouiPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "Updated Vendor") {
		t.Fatalf("oui.txt no fue actualizado: %q", raw)
	}

	db, err := loadBinDB(binPath)
	if err != nil {
		t.Fatalf("loadBinDB: %v", err)
	}
	got, ok := db.lookup([3]byte{0xAA, 0xBB, 0xCC})
	if !ok {
		t.Fatal("AABBCC no encontrado en oui.txt.bin regenerado")
	}
	if got != "Updated Vendor" {
		t.Fatalf("binary vendor = %q, expected Updated Vendor", got)
	}

	iabRaw, err := os.ReadFile(iabPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(iabRaw), "IAB Vendor") {
		t.Fatalf("iab.txt no fue actualizado: %q", iabRaw)
	}
}

func TestUpdateVendorFilesPropagatesDownloadError(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.txt")
	err := UpdateVendorFiles(filepath.Join(dir, "oui.txt"), filepath.Join(dir, "iab.txt"), "file://"+missing, "file://"+missing, 0)
	if err == nil {
		t.Fatal("esperaba error de descarga")
	}
}

func TestIEEEIABRangeLookup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "iab.txt")
	const body = "OUI Organization\r\n" +
		"00-50-C2 (hex) First vendor\r\n" +
		"4A4000-4A4FFF (base 16) First vendor\r\n\r\n" +
		"40-D8-55 (hex) Second vendor\n" +
		"0E1000-0E1FFF (base 16) Second vendor\n" +
		"AA-BB-CC-DD-E (hex) Compact vendor\n" +
		"00-50-C2 (hex) Invalid alignment\n" +
		"123001-124000 (base 16) Invalid alignment\n" +
		"000000-000FFF (base 16) Orphan\n" +
		"XX-YY-ZZ (hex) Invalid header\n" +
		"123000-123FFF (base 16) Invalid header\n"
	if err := os.WriteFile(path, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	m, err := loadIABMap(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(m) != 3 {
		t.Fatalf("unexpected IAB map: %v", m)
	}
	db := NewEmptyVendorDB()
	db.iabVendors = m
	db.ouiVendors["0050C2"] = "Generic OUI"
	for mac, want := range map[string]string{
		"00:50:c2:4a:40:00": "First vendor",
		"00:50:c2:4a:4f:ff": "First vendor",
		"00:50:c2:4a:50:00": "Generic OUI",
		"40:d8:55:0e:1a:bc": "Second vendor",
		"aa:bb:cc:dd:ef:ff": "Compact vendor",
	} {
		if got := db.Lookup(mac); got != want {
			t.Errorf("%s: got %q want %q", mac, got, want)
		}
	}
}

func TestInvalidIABPreservesExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iab.txt")
	const old = "00-50-C2 (hex) Existing\n001000-001FFF (base 16) Existing\n"
	if err := os.WriteFile(path, []byte(old), 0644); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(path, strings.NewReader("<html>error</html>"), "IAB"); err == nil {
		t.Fatal("accepted invalid download")
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != old {
		t.Fatalf("old file changed: %q %v", got, err)
	}
}
