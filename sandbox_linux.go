//go:build linux && (amd64 || arm64)

// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	"intentlock/internal/evaluation"
	policy "intentlock/internal/restrict"
)

const (
	maxSelection = 512
	maxFiles     = 256
	maxInput     = 16 << 20
	maxOutput    = 1 << 20
	maxWorker    = 32 << 20
	wall         = 8 * time.Second
)

var (
	errScope     = errors.New("dedicated cgroup v2 with memory, swap, CPU and task limits required")
	errWorker    = errors.New("analyzer must be a pinned static native ELF")
	errSelection = errors.New("missing or oversized snapshot selection")
	errRun       = errors.New("isolation setup or analyzer failed")
	errLimit     = errors.New("analyzer exceeded output limit")
	errDeadline  = errors.New("analyzer deadline or cancellation")
	errCleanup   = errors.New("job cgroup did not return to idle")
	errAudit     = errors.New("audit sink unavailable")
)

type sandboxEvent struct {
	Model string `json:"model_sha256,omitempty"`
	Plan  string `json:"plan_sha256,omitempty"`
	Risk  string `json:"risk,omitempty"`

	ID        string `json:"job"`
	Snapshot  string `json:"snapshot_sha256"`
	Analyzer  string `json:"analyzer_sha256"`
	Selection string `json:"selection_sha256"`
	Files     int    `json:"files"`
	Bytes     int    `json:"bytes"`
}

func (s sandboxEvent) log(w io.Writer, stage string) error {
	if json.NewEncoder(w).Encode(struct {
		sandboxEvent
		Time  string `json:"time"`
		Stage string `json:"stage"`
	}{s, time.Now().UTC().Format(time.RFC3339Nano), stage}) != nil {
		return errAudit
	}
	return nil
}

func sandboxCLI(args []string) error {
	evaluating := strings.HasPrefix(args[0], "evaluate")
	if evaluating && (len(args) != 7 || !validID(args[6])) {
		return errors.New("usage: intentlock evaluate /store SNAPSHOT_SHA256 /agent AGENT_SHA256 RELATIVE_PATH_OR_DOT PLAN_SHA256 < plan")
	}
	if (!evaluating && len(args) != 6) || !validID(args[2]) || !validID(args[4]) || (args[5] != "." && !validName(args[5])) || !filepath.IsAbs(args[1]) || !filepath.IsAbs(args[3]) {
		return errors.New("usage: intentlock sandbox /store SNAPSHOT_SHA256 /analyzer ANALYZER_SHA256 RELATIVE_PATH_OR_DOT")
	}
	if args[0] == "sandbox" || args[0] == "evaluate" {
		self, e := os.Executable()
		if e != nil {
			return errScope
		}
		argv := []string{"systemd-run", "--user", "--scope", "--quiet", "--collect", "--expand-environment=no", "-p", "MemoryMax=384M", "-p", "MemorySwapMax=0", "-p", "CPUQuota=100%", "-p", "TasksMax=64", "-p", "RuntimeMaxSec=30s", "--", self, args[0] + "-scoped"}
		env := []string{"PATH=/usr/bin:/bin", "LANG=C", "GOMAXPROCS=2"}
		for _, k := range []string{"XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"} {
			if v := os.Getenv(k); v != "" {
				env = append(env, k+"="+v)
			}
		}
		if unix.Exec("/usr/bin/systemd-run", append(argv, args[1:]...), env) != nil {
			return errScope
		}
	}
	if os.Geteuid() == 0 {
		return errors.New("sandbox requires an unprivileged supervisor")
	}
	id := make([]byte, 16)
	rand.Read(id)
	event := sandboxEvent{ID: hex.EncodeToString(id), Snapshot: args[2], Analyzer: args[4], Selection: digest([]byte(args[5]))}
	if evaluating {
		event.Plan = args[6]
		event.Model = evaluation.ModelDigest
	}
	if e := event.log(os.Stderr, "requested"); e != nil {
		return e
	}
	ctx, stop := signal.NotifyContext(context.Background(), unix.SIGTERM, unix.SIGINT)
	defer stop()
	out, e := executeSandbox(ctx, args, &event)
	if e != nil {
		_ = event.log(os.Stderr, "denied")
		return e
	}
	var result []byte
	if evaluating {
		result, e = encode(struct {
			sandboxEvent
			Trust  string          `json:"trust"`
			Mode   string          `json:"mode"`
			Report json.RawMessage `json:"evaluation"`
		}{event, "untrusted", "advisory_only", out})
	} else {
		result, e = encode(struct {
			sandboxEvent
			Trust string `json:"trust"`
			Text  string `json:"text"`
		}{event, "untrusted", string(out)})
	}
	if e != nil || ctx.Err() != nil {
		_ = event.log(os.Stderr, "denied")
		return errDeadline
	}
	if e = event.log(os.Stderr, "cleaned_release"); e != nil {
		return e
	}
	_, e = os.Stdout.Write(result)
	return e
}

func scopeDir() (string, error) {
	b, e := os.ReadFile("/proc/self/cgroup")
	if e != nil || !bytes.HasPrefix(b, []byte("0::/")) {
		return "", errScope
	}
	p := strings.TrimSuffix(string(b[3:]), "\n")
	if strings.Contains(p, "\n") || filepath.Clean(p) != p {
		return "", errScope
	}
	dir := "/sys/fs/cgroup" + p
	var fs unix.Statfs_t
	if unix.Statfs(dir, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return "", errScope
	}
	return dir, nil
}

func checkScope(dir string) error {
	read := func(name string) string {
		b, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	if !strings.Contains("\n"+read("cgroup.stat")+"\n", "\nnr_descendants 0\n") || read("cgroup.procs") != strconv.Itoa(os.Getpid()) || read("memory.swap.max") != "0" {
		return errScope
	}
	for name, cap := range map[string]uint64{"memory.max": 384 << 20, "pids.max": 64} {
		n, e := strconv.ParseUint(read(name), 10, 64)
		if e != nil || n == 0 || n > cap {
			return errScope
		}
	}
	cpu := strings.Fields(read("cpu.max"))
	if len(cpu) != 2 {
		return errScope
	}
	q, e := strconv.ParseUint(cpu[0], 10, 64)
	period, pe := strconv.ParseUint(cpu[1], 10, 64)
	if e != nil || pe != nil || q == 0 || q > period {
		return errScope
	}
	return nil
}

func analyzer(path, id string) ([]byte, error) {
	if filepath.Clean(path) != path {
		return nil, errWorker
	}
	fd, e := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: unix.O_CLOEXEC | unix.O_PATH, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if e != nil {
		return nil, errWorker
	}
	defer unix.Close(fd)
	st, e := metadata(fd)
	if e != nil || kind(st, st.Mnt_id) != "file" || st.Size == 0 || st.Size > maxWorker || st.Mode&07022 != 0 || st.Mode&0111 == 0 || st.Uid != 0 && st.Uid != uint32(os.Geteuid()) {
		return nil, errWorker
	}
	f, e := reopen(fd)
	if e != nil {
		return nil, errWorker
	}
	defer f.Close()
	// The size is already bounded. Avoid geometric buffer growth and copies
	// for a worker with embedded weights, including under race instrumentation.
	b := make([]byte, int(st.Size))
	if _, e = io.ReadFull(f, b); e != nil {
		return nil, errWorker
	}
	after, e := metadata(fd)
	if e != nil || after.Ctime != st.Ctime || after.Size != st.Size || after.Nlink != 1 || digest(b) != id {
		return nil, errWorker
	}
	// Parse only bytes already authenticated by the operator-supplied digest.
	file, e := elf.NewFile(bytes.NewReader(b))
	if e != nil {
		return nil, errWorker
	}
	defer file.Close()
	arch := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}
	if file.Machine != arch[runtime.GOARCH] || file.Class != elf.ELFCLASS64 || file.Type != elf.ET_EXEC {
		return nil, errWorker
	}
	for _, p := range file.Progs {
		if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
			return nil, errWorker
		}
	}
	return b, nil
}

// Selection must match a whole path or one subtree. Copy only those bytes
// into the isolated job, without a mount of the host store or source.
func selection(records []record, name string) ([]record, error) {
	if name != "." && !validName(name) {
		return nil, errSelection
	}
	var chosen []record
	files, size := 0, 0
	found := name == "."
	for _, r := range records {
		if name != "." && r.name != name && !strings.HasPrefix(r.name, name+"/") {
			continue
		}
		if r.name == name {
			found = true
		}
		if len(r.name) > 4000 {
			return nil, errSelection
		}
		if r.tag != 'd' {
			files++
			size += len(r.data)
		}
		if len(chosen) >= maxSelection || files > maxFiles || size > maxInput {
			return nil, errSelection
		}
		chosen = append(chosen, r)
	}
	if !found {
		return nil, errSelection
	}
	return chosen, nil
}

type transfers struct {
	files    []*os.File
	plan     []byte
	expected []evaluation.File
}

func (t *transfers) close() {
	for _, f := range t.files {
		f.Close()
	}
	t.files = nil
}
func (t *transfers) add(data []byte) (string, error) {
	n, e := createMemory()
	if e != nil {
		return "", e
	}
	f := os.NewFile(uintptr(n), "transfer")
	t.files = append(t.files, f)
	if e = writeAll(n, data); e != nil {
		return "", e
	}
	const required = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
	if _, e = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, required); e != nil {
		return "", e
	}
	flags, e := unix.FcntlInt(f.Fd(), unix.F_GET_SEALS, 0)
	if e != nil || flags&(required|unix.F_SEAL_EXEC) != required|unix.F_SEAL_EXEC {
		return "", errRun
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return "", e
	}
	return strconv.Itoa(len(t.files) + 2), nil
}
func (t *transfers) stage(exe []byte, records []record, ev *sandboxEvent) ([]string, error) {
	var code bytes.Buffer
	if e := binary.Write(&code, binary.LittleEndian, policy.Sandbox()); e != nil {
		return nil, e
	}
	filter, e := t.add(code.Bytes())
	if e != nil {
		return nil, e
	}
	worker, e := t.add(exe)
	if e != nil {
		return nil, e
	}
	args := []string{"--unshare-user", "--unshare-pid", "--as-pid-1", "--unshare-net", "--unshare-ipc", "--unshare-uts", "--hostname", "intentlock", "--unshare-cgroup", "--disable-userns", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv", "--setenv", "HOME", "/tmp", "--setenv", "TMPDIR", "/tmp", "--setenv", "GOMAXPROCS", "2",
		"--perms", "0500", "--ro-bind-data", worker, "/analyzer",
		"--size", "25165824", "--tmpfs", "/workspace"}
	if ev.Plan != "" {
		id, e := t.add(append([]byte(ev.ID+"\n"), t.plan...))
		if e != nil {
			return nil, e
		}
		args = append(args, "--perms", "0400", "--file", id, "/request")
	}
	for _, r := range records {
		dest := "/workspace/" + r.name
		if r.tag == 'd' {
			args = append(args, "--dir", dest)
			continue
		}
		id, e := t.add(r.data)
		if e != nil {
			return nil, e
		}
		if ev.Plan != "" {
			t.expected = append(t.expected, evaluation.Describe(r.name, r.data))
		}
		ev.Files++
		ev.Bytes += len(r.data)
		args = append(args, "--perms", "0400", "--file", id, dest)
	}
	args = append(args, "--remount-ro", "/workspace", "--size", "8388608", "--perms", "0700", "--tmpfs", "/tmp", "--remount-ro", "/", "--chdir", "/workspace", "--seccomp", filter)
	// Pass names as inert data on a sealed descriptor, never through a shell.
	buf := strings.Join(args, "\x00") + "\x00"
	if len(buf) > 1<<20 {
		return nil, errSelection
	}
	fd, e := t.add([]byte(buf))
	if e != nil {
		return nil, e
	}
	return []string{"--args", fd, "--", "/analyzer"}, nil
}

type captureOutput struct {
	data     bytes.Buffer
	stop     context.CancelFunc
	overflow bool
}

func (o *captureOutput) Write(b []byte) (int, error) {
	if len(b) > maxOutput-o.data.Len() {
		o.overflow = true
		o.stop()
		return 0, errLimit
	}
	return o.data.Write(b)
}

func invoke(ctx context.Context, argv []string, t *transfers) ([]byte, error) {
	job, cancel := context.WithTimeout(ctx, wall)
	defer cancel()
	out := captureOutput{stop: cancel}
	cmd := exec.CommandContext(job, "/usr/bin/bwrap", argv...)
	cmd.Dir = "/"
	cmd.Env = []string{"LANG=C"}
	cmd.SysProcAttr = &unix.SysProcAttr{Pdeathsig: unix.SIGKILL}
	cmd.ExtraFiles = t.files
	cmd.Stdout = &out
	cmd.WaitDelay = 500 * time.Millisecond
	// Scope the parent-death signal to a stable supervisor thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	err := cmd.Run()
	if out.overflow {
		return nil, errLimit
	}
	if job.Err() != nil {
		return nil, errDeadline
	}
	if err != nil {
		return nil, errRun
	}
	b := out.data.Bytes()
	if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
		return nil, errors.New("invalid analyzer output")
	}
	return b, nil
}

func prepare(t *transfers, args []string, event *sandboxEvent) ([]string, error) {
	if event.Plan != "" {
		st, e := os.Stdin.Stat()
		if e != nil || !st.Mode().IsRegular() || st.Size() > evaluation.MaxPlan {
			return nil, evaluation.ErrInvalid
		}
		t.plan, e = io.ReadAll(io.LimitReader(os.Stdin, evaluation.MaxPlan+1))
		if e != nil || digest(t.plan) != event.Plan {
			return nil, evaluation.ErrInvalid
		}
		if _, e = evaluation.Parse(t.plan); e != nil {
			return nil, e
		}
	}
	exe, e := analyzer(args[3], args[4])
	if e != nil {
		return nil, e
	}
	store, e := privateStore(args[1])
	if e != nil {
		return nil, e
	}
	defer unix.Close(store)
	b, e := loadObject(store, args[2])
	if e != nil {
		return nil, e
	}
	mem, e := createMemory()
	if e != nil {
		return nil, e
	}
	defer unix.Close(mem)
	frozen, e := seal(mem, b)
	if e != nil {
		return nil, e
	}
	defer unix.Munmap(frozen)
	if digest(frozen) != args[2] {
		return nil, errors.New("snapshot digest mismatch")
	}
	records, e := parseArchive(frozen)
	if e != nil {
		return nil, e
	}
	records, e = selection(records, args[5])
	if e != nil {
		return nil, e
	}
	return t.stage(exe, records, event)
}

func executeSandbox(ctx context.Context, args []string, event *sandboxEvent) ([]byte, error) {
	dir, e := scopeDir()
	if e != nil || checkScope(dir) != nil {
		return nil, errScope
	}
	var fs unix.Statfs_t
	if unix.Statfs("/proc", &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return nil, errScope
	}
	for kind, n := range map[int]uint64{unix.RLIMIT_CORE: 0, unix.RLIMIT_NOFILE: 512, unix.RLIMIT_FSIZE: 32 << 20} {
		var prior unix.Rlimit
		if unix.Getrlimit(kind, &prior) != nil {
			return nil, errScope
		}
		n = min(n, prior.Cur)
		if unix.Setrlimit(kind, &unix.Rlimit{Cur: n, Max: n}) != nil {
			return nil, errScope
		}
	}
	runtime.GOMAXPROCS(2)
	var tr transfers
	defer tr.close()
	argv, e := prepare(&tr, args, event)
	if e != nil {
		return nil, e
	}
	if e = checkScope(dir); e != nil {
		return nil, e
	}
	if e = event.log(os.Stderr, "verified_launch"); e != nil {
		return nil, e
	}
	out, e := invoke(ctx, argv, &tr)
	tr.close()
	// Never release output if a descendant survives, or a limit changed.
	until := time.Now().Add(time.Second)
	for checkScope(dir) != nil {
		if time.Now().After(until) {
			return nil, errCleanup
		}
		time.Sleep(10 * time.Millisecond)
	}
	if e == nil && event.Plan != "" {
		report, err := evaluation.Verify(out, event.ID, tr.plan, tr.expected)
		if err != nil {
			return nil, err
		}
		event.Risk = report.Risk
		return json.Marshal(report)
	}
	return out, e
}
