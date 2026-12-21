// Copyright 2026 Protocol-X. Local, read-only MCP. No signing capability.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
)

var runnerPin, workerPin string

type empty struct{}
type lookup struct {
	ID string `json:"trace_id" jsonschema:"Trace ID returned by intentlock_review in this session"`
}

func server(s *session) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "intentlock", Version: "7.0.0-advisory"}, nil)
	no := false
	ann := &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: &no, DestructiveHint: &no}
	mcp.AddTool(srv, &mcp.Tool{Name: "intentlock_review", Description: "Rehearse a read of the operator-pinned tool description and inspect its full snapshot. Return a review trace. Never authorizes execution.", Annotations: ann},
		func(ctx context.Context, req *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, Trace, error) {
			t, e := s.review(ctx)
			return nil, t, e
		})
	mcp.AddTool(srv, &mcp.Tool{Name: "intentlock_trace", Description: "Recall one review trace from this session. Does not refresh provenance or confer permission.", Annotations: ann},
		func(ctx context.Context, req *mcp.CallToolRequest, in lookup) (*mcp.CallToolResult, Trace, error) {
			t, e := s.trace(in.ID)
			return nil, t, e
		})
	return srv
}
func run(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "serve-intake" {
		return serveIntake(ctx, args[1:])
	}
	if len(args) > 0 && args[0] == "serve-snapshot" {
		return serveSnapshot(ctx, args[1:])
	}
	if len(args) < 3 || len(args) > 4 || !validHex(runnerPin, 32) || !validHex(workerPin, 32) {
		return errClosed
	}
	cfg, e := load(args[1], args[2])
	if e != nil {
		return e
	}
	if args[0] == "publisher" || args[0] == "reviewer" {
		var digest string
		if len(args) == 4 {
			digest = args[3]
		}
		msg := cfg.statement(args[0], digest)
		if msg == nil {
			return errClosed
		}
		_, e = os.Stdout.Write(msg)
		return e
	}
	if len(args) != 3 {
		return errClosed
	}
	path, e := os.Executable()
	if e != nil {
		return errClosed
	}
	s := newSession(cfg, filepath.Dir(path))
	switch args[0] {
	case "serve":
		return server(s).Run(ctx, &mcp.StdioTransport{MaxLineLength: 65536})
	case "review":
		t, e := s.review(ctx)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(t)
	}
	return errClosed
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if run(ctx, os.Args[1:]) != nil {
		fmt.Fprintln(os.Stderr, errClosed)
		os.Exit(1)
	}
}
