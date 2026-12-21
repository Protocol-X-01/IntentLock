// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func dir(t *testing.T) string {
	t.Helper()
	p := t.TempDir()
	must(t, os.Chmod(p, 0700))
	return p
}
func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	p, k, e := ed25519.GenerateKey(rand.Reader)
	must(t, e)
	return p, k
}
func setup(t *testing.T) (vault, *local, ed25519.PrivateKey) {
	t.Helper()
	p, k := keys(t)
	l, e := openLocal(dir(t), dir(t), "ops")
	must(t, e)
	t.Cleanup(l.Close)
	return vault{l, "ops", p, time.Now}, l, k
}
func issue(t *testing.T, k ed25519.PrivateKey, pin, text string) []byte {
	t.Helper()
	b, e := sign(k, "ops", pin, time.Now().Add(24*time.Hour), []byte(text))
	must(t, e)
	return b
}
func put(t *testing.T, v vault, k ed25519.PrivateKey, pin, text string) checkpoint {
	t.Helper()
	c, e := v.commit(t.Context(), pin, issue(t, k, pin, text))
	must(t, e)
	return c
}
func TestSignatureAndCanonicalForm(t *testing.T) {
	p, k := keys(t)
	b := issue(t, k, "genesis", "private test instruction")
	_, e := authenticate(b, "ops", p)
	must(t, e)
	other, _ := keys(t)
	if _, e := authenticate(b, "ops", other); e == nil {
		t.Fatal("wrong key")
	}
	if _, e := authenticate(b, "other", p); e == nil {
		t.Fatal("wrong scope")
	}
	for i := range b {
		x := bytes.Clone(b)
		x[i] ^= 1
		if _, e := authenticate(x, "ops", p); e == nil {
			t.Fatal("changed byte", i)
		}
	}
	for _, x := range [][]byte{nil, b[:len(b)-1], append(bytes.Clone(b), ' '), append([]byte(`{"record":{},`), b[1:]...), append([]byte(`{"extra":0,`), b[1:]...)} {
		if _, e := authenticate(x, "ops", p); e == nil {
			t.Fatal("noncanonical")
		}
	}
	for _, s := range []string{"", " ", "\x00", "\xff", strings.Repeat("x", maxText+1)} {
		if _, e := sign(k, "ops", "genesis", time.Now(), []byte(s)); e == nil {
			t.Fatal("invalid text")
		}
	}
	for _, pin := range []string{"", "0:", "-1:" + hash(b), "01:" + hash(b), "1:" + strings.ToUpper(hash(b)), "1:short", "genesis ", "1000000000000:" + hash(b)} {
		if _, e := previous(pin); e == nil {
			t.Fatal(pin)
		}
	}
	b = issue(t, k, "genesis", strings.Repeat("<", maxText))
	if _, e = authenticate(b, "ops", p); e != nil {
		t.Fatal(e)
	}
}
func TestRollbackAndHistory(t *testing.T) {
	v, l, k := setup(t)
	a := put(t, v, k, "genesis", "old")
	b := put(t, v, k, a.pin(), "current")
	if _, e := v.commit(t.Context(), a.pin(), issue(t, k, a.pin(), "fork")); e == nil {
		t.Fatal("fork accepted")
	}
	if _, _, e := v.read(t.Context(), a.pin(), false); e == nil {
		t.Fatal("stale receipt")
	}
	_, d, e := v.read(t.Context(), b.pin(), true)
	must(t, e)
	if d.Text != "current" {
		t.Fatal("wrong version")
	}
	// Replace latest bytes with the entirely valid prior object.
	path := "/proc/self/fd/" + fmt.Sprint(l.objects.Fd()) + "/"
	old, e := os.ReadFile(path + a.Digest + ".record")
	must(t, e)
	current, e := os.ReadFile(path + b.Digest + ".record")
	must(t, e)
	replace := func(data []byte) {
		name := path + b.Digest + ".record"
		must(t, os.Remove(name))
		must(t, os.WriteFile(name, data, 0400))
	}
	replace(old)
	if _, _, e = v.read(t.Context(), b.pin(), false); e == nil {
		t.Fatal("valid old object released")
	}
	replace(current)
	// Simulate simultaneous restore of both storage domains. External receipt survives.
	must(t, unix.Unlinkat(int(l.ledger.Fd()), l.file(b.Epoch), 0))
	must(t, os.Remove(path+b.Digest+".record"))
	if _, _, e = v.read(t.Context(), b.pin(), false); e == nil {
		t.Fatal("dual rollback")
	}
	if _, e = v.commit(t.Context(), b.pin(), issue(t, k, b.pin(), "new")); e == nil {
		t.Fatal("advanced from missing receipt")
	}
}
func TestAuditDamage(t *testing.T) {
	v, l, k := setup(t)
	a := put(t, v, k, "genesis", "secret")
	b := put(t, v, k, a.pin(), "active")
	must(t, unix.Unlinkat(int(l.objects.Fd()), a.Digest+".record", 0))
	if _, _, e := v.read(t.Context(), b.pin(), true); e == nil {
		t.Fatal("audit missed deletion")
	}
	must(t, unix.Unlinkat(int(l.ledger.Fd()), l.file(1), 0))
	if _, _, e := v.read(t.Context(), b.pin(), false); e == nil {
		t.Fatal("missing checkpoint")
	}
}
func TestWriterRace(t *testing.T) {
	v, l, k := setup(t)
	old := put(t, v, k, "genesis", "old")
	const count = 16
	var wg sync.WaitGroup
	wins := make(chan checkpoint, count)
	for i := 0; i < count; i++ {
		b := issue(t, k, old.pin(), fmt.Sprint(i))
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, e := v.commit(t.Context(), old.pin(), b)
			if e == nil {
				wins <- c
			}
		}()
	}
	wg.Wait()
	close(wins)
	if len(wins) != 1 {
		t.Fatalf("%d successful commits", len(wins))
	}
	win := <-wins
	current, e := l.head(t.Context())
	must(t, e)
	if current != win {
		t.Fatal("head mismatch")
	}
	_, _, e = v.read(t.Context(), win.pin(), true)
	must(t, e)
}

type faults struct {
	backend
	lost, short, down bool
	calls             int
	swapAt            int
}

func (f *faults) head(ctx context.Context) (checkpoint, error) {
	f.calls++
	if f.down {
		return checkpoint{}, ledgerFailure
	}
	c, e := f.backend.head(ctx)
	if f.calls == f.swapAt {
		c.Epoch++
	}
	return c, e
}
func (f *faults) load(ctx context.Context, c checkpoint) ([]byte, time.Time, error) {
	b, until, e := f.backend.load(ctx, c)
	if f.short {
		until = time.Now()
	}
	return b, until, e
}
func (f *faults) appendCheckpoint(ctx context.Context, c checkpoint) error {
	e := f.backend.appendCheckpoint(ctx, c)
	if f.lost {
		return errors.New("lost acknowledgement")
	}
	return e
}
func TestRecovery(t *testing.T) {
	v, l, k := setup(t)
	f := &faults{backend: l, short: true}
	v.store = f
	b := issue(t, k, "genesis", "original")
	if _, e := v.commit(t.Context(), "genesis", b); e == nil {
		t.Fatal("short retention")
	}
	got, e := l.head(t.Context())
	must(t, e)
	if got.Epoch != 0 {
		t.Fatal("advanced on failed readback")
	}
	f.short = false
	f.lost = true
	if _, e := v.commit(t.Context(), "genesis", b); !errors.Is(e, conflict) {
		t.Fatal(e)
	}
	pin := "1:" + hash(b)
	_, d, e := v.read(t.Context(), pin, true)
	must(t, e)
	if d.Text != "original" {
		t.Fatal("lost write")
	}
	f.lost = false
	f.swapAt = f.calls + 2
	if _, _, e = v.read(t.Context(), pin, false); e == nil {
		t.Fatal("concurrent head change")
	}
	f.down = true
	if _, _, e = v.read(t.Context(), pin, false); e == nil {
		t.Fatal("outage")
	}
	f.down = false
	v.now = func() time.Time { return time.Unix(d.Until, 0) }
	if _, _, e = v.read(t.Context(), pin, false); !errors.Is(e, expired) {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, e = v.read(ctx, pin, false); e == nil {
		t.Fatal("cancelled")
	}
}
func TestLocalPaths(t *testing.T) {
	x, y := dir(t), dir(t)
	if _, e := openLocal(x, x, "ops"); e == nil {
		t.Fatal("same directory")
	}
	must(t, os.Symlink(x, y+"/alias"))
	if _, e := privateDir(y + "/alias"); e == nil {
		t.Fatal("symlink")
	}
	must(t, os.Chmod(x, 0755))
	if _, e := privateDir(x); e == nil {
		t.Fatal("permissions")
	}
	f, e := privateDir(y)
	must(t, e)
	defer f.Close()
	must(t, unix.Mkfifo(y+"/pipe", 0400))
	if _, e := readFile(f, "pipe", 100); e == nil {
		t.Fatal("fifo")
	}
	must(t, os.WriteFile(y+"/key", []byte("a"), 0400))
	must(t, os.Link(y+"/key", y+"/copy"))
	if _, e := readFile(f, "key", 100); e == nil {
		t.Fatal("hardlink")
	}
	if _, e := readFile(f, filepath.Join("..", "secret"), 100); e == nil {
		t.Fatal("escape")
	}
}

type failedLog struct{}

func (failedLog) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func TestCLI(t *testing.T) {
	kd, a, b := dir(t), dir(t), dir(t)
	secret := "sensitive instruction"
	call := func(ok bool, input string, args ...string) string {
		t.Helper()
		var out, logs bytes.Buffer
		rc := run(t.Context(), args, strings.NewReader(input), &out, &logs)
		if (rc == 0) != ok || !ok && out.Len() > 0 || strings.Contains(logs.String(), secret) {
			t.Fatalf("rc=%d log=%s", rc, logs.String())
		}
		return strings.TrimSuffix(out.String(), "\n")
	}
	pub := call(true, "", "keygen", kd)
	if _, e := hex.DecodeString(pub); e != nil || len(pub) != 64 {
		t.Fatal("public")
	}
	call(false, "", "keygen", kd)
	if call(true, "", "public", kd) != pub {
		t.Fatal("key overwritten")
	}
	args := []string{"local", a, b, "ops", pub}
	until := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	signed := call(true, secret, "sign", kd, "ops", "genesis", until)
	call(false, "", append(args, "head")...)
	var r result
	must(t, json.Unmarshal([]byte(call(true, signed+"\n", append(args, "init")...)), &r))
	if r.Text != "" || r.Pin != "1:"+hash([]byte(signed)) {
		t.Fatal("bad receipt")
	}
	call(false, signed, append(args, "init")...)
	call(false, "", append(args, "read", "")...)
	call(false, "", append(args, "read", "genesis")...)
	if !strings.Contains(call(true, "", append(args, "read", r.Pin)...), secret) {
		t.Fatal("missing instruction")
	}
	var out bytes.Buffer
	if run(t.Context(), append(args, "read", r.Pin), strings.NewReader(""), &out, failedLog{}) == 0 || out.Len() != 0 {
		t.Fatal("audit failure")
	}
}
func FuzzSignedRecord(f *testing.F) {
	p, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		f.Fatal(e)
	}
	b, e := sign(k, "ops", "genesis", time.Unix(2000000000, 0), []byte("example"))
	if e != nil {
		f.Fatal(e)
	}
	f.Add(b)
	f.Add([]byte(`{}`))
	f.Add([]byte{0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		if _, err := authenticate(data, "ops", p); err == nil && !bytes.Equal(b, data) {
			t.Fatal("unexpected acceptance")
		}
	})
}

func TestReceiptAndDeadline(t *testing.T) {
	p, k := keys(t)
	a := issue(t, k, "genesis", "reviewed")
	args := []string{"receipt", "ops", hex.EncodeToString(p)}
	receipt, e := command(t.Context(), args, bytes.NewReader(a), io.Discard, time.Now)
	must(t, e)
	if string(receipt) != "1:"+hash(a) {
		t.Fatal("incorrect receipt")
	}
	if _, e = command(t.Context(), args, strings.NewReader("broken"), io.Discard, time.Now); e == nil {
		t.Fatal("unauthenticated receipt")
	}
	v, _, key := setup(t)
	for _, until := range []time.Time{time.Now().Add(-time.Second), time.Now().AddDate(11, 0, 0)} {
		b, e := sign(key, "ops", "genesis", until, []byte("example"))
		must(t, e)
		if _, e = v.commit(t.Context(), "genesis", b); e == nil {
			t.Fatal("unsafe deadline")
		}
	}
}
func TestRestarts(t *testing.T) {
	a, b := dir(t), dir(t)
	pub, key := keys(t)
	l, e := openLocal(a, b, "ops")
	must(t, e)
	v := vault{l, "ops", pub, time.Now}
	pin := "genesis"
	for i := 0; i < 32; i++ {
		c := put(t, v, key, pin, fmt.Sprintf("revision %d", i))
		pin = c.pin()
	}
	l.Close()
	l, e = openLocal(a, b, "ops")
	must(t, e)
	defer l.Close()
	v.store = l
	_, d, e := v.read(t.Context(), pin, true)
	must(t, e)
	if d.Epoch != 32 || d.Text != "revision 31" {
		t.Fatal("restarted on wrong epoch")
	}
}
