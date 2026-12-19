package main

import (
	"bytes"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixtureRSC = `<!--vendor--><?xml version="1.0"?><list name="netmgr_config"><listitem name="prairie"><data name="rsb"> 0 </data><data name="rsc" type="int"> 0 </data></listitem><listitem name="olympic"><data type="int" name="rsc">0</data></listitem><listitem name="other"><data name="rsc" type="int"> 0 </data></listitem></list>`

func TestRSCPlan(t *testing.T) {
	b := []byte(fixtureRSC)
	o, s := rscPlan(b)
	if s != "runtime" || len(o) != len(b) || !bytes.Contains(o, []byte(`name="rsb"> 0`)) || !bytes.Contains(o, []byte(`name="other"><data name="rsc" type="int"> 0`)) {
		t.Fatal(s)
	}
	if _, s = rscPlan(o); s != "enabled" {
		t.Fatal(s)
	}
	for _, bad := range []string{"", fixtureRSC + "<x/>", strings.Replace(fixtureRSC, "olympic", "prairie", 1), strings.Replace(fixtureRSC, "olympic", "different", 1), strings.Replace(fixtureRSC, ">0<", ">2<", 1), strings.Replace(fixtureRSC, ">0<", "><!--0--><", 1)} {
		if o, s := rscPlan([]byte(bad)); o != nil {
			t.Fatal(s)
		}
	}
}
func TestRSCOnce(t *testing.T) {
	dir := t.TempDir()
	original := rscFiles
	defer func() { rscFiles = original }()
	cfg := []byte(fixtureRSC)
	if base := os.Getenv("RSC_TEST_CONFIG"); base != "" {
		var e error
		cfg, e = os.ReadFile(base)
		if e != nil {
			t.Fatal(e)
		}
		if _, s := rscPlan(cfg); s != "stock" {
			t.Fatal(s)
		}
	}
	p := rscPaths{filepath.Join(dir, "stock"), filepath.Join(dir, "saved"), filepath.Join(dir, "trial"), filepath.Join(dir, "request")}
	rscFiles = p
	write := func(path string, data []byte) {
		if e := os.WriteFile(path, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write(p.config, cfg)
	a := app{runtime: &coreRuntime{helper: "test"}}
	request := func(action string, consent bool, want int) {
		r := httptest.NewRequest("POST", "/api/rsc?"+action, nil)
		if consent {
			r.Header.Set("X-Vload-Trial", "one-boot")
		}
		w := httptest.NewRecorder()
		a.rscAPI(w, r)
		if w.Code != want {
			t.Fatalf("%s %d %s", action, w.Code, p.state())
		}
	}
	request("arm", false, 400)
	request("arm", true, 200)
	request("arm", true, 409)
	request("cancel", true, 200)
	request("arm", true, 200)
	count := 0
	fail := func(src, dst string) error {
		count++
		if p.state() == "armed" {
			t.Fatal("not consumed")
		}
		return errors.New("mount failure")
	}
	if p.consume(fail) == nil || p.consume(fail) != nil || count != 1 {
		t.Fatal("unexpected retry")
	}
	os.Remove(p.trial)
	request("arm", true, 200)
	alt := append(bytes.Clone(cfg), []byte("<!--local settings-->")...)
	write(p.config, alt)
	if e := p.consume(fail); e == nil || e.Error() != "changed" || count != 1 {
		t.Fatal(e)
	}
	request("arm", true, 200)
	write(p.persistent, alt)
	if digest(cfg) == stockDigest {
		write(p.config, cfg)
	}
	if e := p.consume(func(src, dst string) error {
		got, e := os.ReadFile(src)
		want, _ := rscPlan(alt)
		if e != nil || !bytes.Equal(got, want) {
			t.Fatal("lost runtime settings")
		}
		if e = os.Remove(dst); e != nil {
			return e
		}
		return os.Link(src, dst)
	}); e != nil || p.state() != "overlay" {
		t.Fatal(e, p.state())
	}
	request("arm", true, 409)
}
