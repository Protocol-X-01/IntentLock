// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"golang.org/x/sys/unix"
)

type event struct {
	Time     string `json:"time"`
	Request  string `json:"request"`
	Action   string `json:"action,omitempty"`
	Policy   string `json:"policy_sha256,omitempty"`
	Rule     string `json:"rule,omitempty"`
	Worker   string `json:"worker_sha256,omitempty"`
	Decision string `json:"decision"`
	Bytes    int    `json:"bytes,omitempty"`
}

func (a event) log(w io.Writer, decision string) error {
	a.Time = time.Now().UTC().Format(time.RFC3339Nano)
	a.Decision = decision
	return json.NewEncoder(w).Encode(a)
}

type result struct {
	Trust string `json:"trust"`
	Rule  string `json:"rule,omitempty"`
	Text  string `json:"text"`
}

func envelope(id string, data []byte) []byte {
	b, _ := json.Marshal(result{"untrusted", id, string(data)})
	// Ensure controls, bidi markers and non-ASCII characters cannot affect terminals.
	out := make([]byte, 0, len(b)+1)
	for _, c := range string(b) {
		switch {
		case c < 127:
			out = append(out, byte(c))
		case c <= 0xffff:
			out = fmt.Appendf(out, "\\u%04x", c)
		default:
			c -= 65536
			out = fmt.Appendf(out, "\\u%04x\\u%04x", 0xd800+c/1024, 0xdc00+c%1024)
		}
	}
	return append(out, '\n')
}

func execute(ctx context.Context, args []string, a *event, audit io.Writer, roots *x509.CertPool) ([]byte, error) {
	usage := errors.New("usage_check_POLICY_or_fetch_POLICY_ID_or_run_POLICY_ID_WORKER_or_offline_WORKER")
	if len(args) < 2 {
		return nil, usage
	}
	switch args[0] {
	case "check", "offline":
		if len(args) != 2 {
			return nil, usage
		}
	case "fetch":
		if len(args) != 3 {
			return nil, usage
		}
	case "run":
		if len(args) != 4 {
			return nil, usage
		}
	default:
		return nil, usage
	}
	a.Action = args[0]
	var data, exe []byte
	var err error
	if a.Action == "offline" || a.Action == "run" {
		exe, err = trustedFile(args[len(args)-1], 32<<20)
		if err != nil {
			return nil, errors.New("worker_file_denied")
		}
		a.Worker = hash(exe)
	}
	if a.Action != "offline" {
		raw, err := trustedFile(args[1], maxPolicy)
		if err != nil {
			return nil, errors.New("policy_file_denied")
		}
		a.Policy = hash(raw)
		rules, err := parsePolicy(raw)
		if err != nil {
			return nil, err
		}
		if a.Action == "check" {
			return []byte(fmt.Sprintf("{\"rules\":%d,\"policy_sha256\":%q}\n", len(rules), a.Policy)), nil
		}
		r, ok := rules[args[2]]
		if !ok {
			return nil, errors.New("rule_denied")
		}
		a.Rule = args[2]
		if roots == nil {
			ca, e := os.ReadFile("/etc/ssl/certs/ca-certificates.crt")
			roots = x509.NewCertPool()
			if e != nil || !roots.AppendCertsFromPEM(ca) {
				return nil, errors.New("trust_store_failed")
			}
		}
		if a.log(audit, "authorize_single_get") != nil {
			return nil, errors.New("audit_failed")
		}
		fetchCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		data, err = fetch(fetchCtx, r, roots)
		if err != nil {
			return nil, err
		}
		a.Bytes = len(data)
	}
	if exe != nil {
		if a.log(audit, "start_isolated_worker") != nil {
			return nil, errors.New("audit_failed")
		}
		job, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		data, err = worker(job, exe, envelope(a.Rule, data))
		if err != nil {
			return nil, err
		}
	}
	return envelope(a.Rule, data), nil
}

func run(ctx context.Context, args []string, out, audit io.Writer) int {
	var id [16]byte
	rand.Read(id[:])
	a := event{Request: hex.EncodeToString(id[:])}
	b, err := execute(ctx, args, &a, audit, nil)
	if err != nil {
		_ = a.log(audit, err.Error())
		return 1
	}
	if ctx.Err() != nil || a.log(audit, "release") != nil {
		return 1
	}
	if _, err = out.Write(b); err != nil {
		_ = a.log(audit, "output_failed")
		return 1
	}
	return 0
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), unix.SIGINT, unix.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	cancel()
	os.Exit(code)
}
