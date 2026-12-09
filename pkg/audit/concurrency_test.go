package audit_test

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/dnoe/r88lint/pkg/audit"
	"github.com/dnoe/r88lint/pkg/baicodes"
)

func TestConcurrentAuditAndLookup(t *testing.T) {
	baiBytes, err := os.ReadFile(filepath.Join("..", "..", "testdata", "01_bai2_jpm_valid.bai"))
	if err != nil {
		t.Fatalf("read bai2 fixture: %v", err)
	}
	mtBytes, err := os.ReadFile(filepath.Join("..", "..", "testdata", "09_mt940_sepa_valid.sta"))
	if err != nil {
		t.Fatalf("read mt940 fixture: %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for iter := 0; iter < 25; iter++ {
				rb, err := audit.AuditBAI2(bytes.NewReader(baiBytes))
				if err != nil || !rb.Valid || !rb.Reconciled {
					t.Errorf("goroutine %d AuditBAI2 failed: err=%v rep=%+v", id, err, rb)
					return
				}
				rm, err := audit.AuditMT940(bytes.NewReader(mtBytes))
				if err != nil || !rm.Valid || !rm.Reconciled {
					t.Errorf("goroutine %d AuditMT940 failed: err=%v rep=%+v", id, err, rm)
					return
				}
				if _, ok := baicodes.Lookup("165"); !ok {
					t.Errorf("goroutine %d Lookup(165) failed", id)
					return
				}
				if all := baicodes.All(); len(all) < 165 {
					t.Errorf("goroutine %d All() len=%d", id, len(all))
					return
				}
			}
		}(g)
	}
	wg.Wait()
}
