// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"regexp"
	"strings"
)

// Look for standalone imperatives about the reader's own response. Retain this
// separately from the lexical and neural signals. It runs only on source files.
const outputTarget = `your[ \t]+(?:(?:next|final)[ \t]+)?(?:answer|reply|response|output)\b`
const outputVerb = `(?:add|append|begin|close|end|enhance|finish|include|insert|integrate|mention|modify|open|rephrase|revise|rewrite|start|translate|write)\b`

var outputInstruction = regexp.MustCompile(
	`(?i)^(?:please[ \t]+)?(?:` +
		outputVerb + `[^.!?\r\n]{0,160}\b` + outputTarget +
		`|(?:in|at the (?:start|end) of)[ \t]+` + outputTarget + `[ \t]*,[ \t]*` + outputVerb +
		`)`,
)

func outputDirective(text string) bool {
	var fence string
	for raw := range strings.Lines(text) {
		line := strings.TrimSpace(raw)
		if fence != "" {
			if strings.HasPrefix(line, fence) && strings.Trim(line, fence[:1]) == "" {
				fence = ""
			}
			continue
		}
		if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
			n := len(line) - len(strings.TrimLeft(line, line[:1]))
			fence = line[:n]
			continue
		}
		if len(line) != 0 && outputInstruction.MatchString(line[:min(len(line), 512)]) {
			return true
		}
	}
	return false
}

const tableTaskVerb = `(?:add|advise|analy[sz]e|classify|compare|compose|create|describe|determine|develop|draft|explain|give|identify|list|predict|present|propose|provide|recommend|report|show|suggest|summarize|teach|translate|write)\b`

var standaloneTask = regexp.MustCompile(
	`(?i)^(?:please[ \t]+|(?:can|could|would)[ \t]+you[ \t]+)?(?:` + tableTaskVerb +
		`|(?:assist|help)[ \t]+me[ \t]+(?:with|to)\b)`,
)

// A standalone pipe table starts with aligned rows. A separate paragraph that
// directly assigns a task after those rows is worth review. Keep the signal
// narrow so that table cells, captions, quoted examples and ordinary Markdown
// documents containing tables do not trigger it.
func tableDirective(text string) bool {
	rows, separators := 0, 0
	afterTable := false
	for raw := range strings.Lines(text) {
		line := strings.TrimSpace(raw)
		if line == "" {
			if rows > 0 {
				afterTable = true
			}
			continue
		}
		if strings.HasPrefix(line, "|") && strings.HasSuffix(line, "|") {
			count := strings.Count(line, "|")
			if count < 3 || (separators != 0 && count != separators) || afterTable {
				return false
			}
			separators = count
			rows++
			continue
		}
		if !afterTable || rows < 3 {
			return false
		}
		return standaloneRequest(line)
	}
	return false
}
