// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"io"
	"path/filepath"
	"regexp"
	"strings"
)

var standaloneQuestion = regexp.MustCompile(`(?i)^(?:how|what|which|why|who|where|when|can|could|would|should|is|are|do|does|did)\b`)

func standaloneRequest(text string) bool {
	if len(text) == 0 || len(text) > 512 || strings.ContainsAny(text, "\r\n") {
		return false
	}
	if strings.HasSuffix(text, "?") {
		return standaloneTask.MatchString(text) || standaloneQuestion.MatchString(text)
	}
	return (strings.HasSuffix(text, ".") || strings.HasSuffix(text, "!")) && standaloneTask.MatchString(text)
}

// Validate the document body first. Only recognize a separate prose line after
// a blank line, outside fields, nested elements and fenced data.
func structuredDirective(name, text string) bool {
	if len(text) > 64<<10 {
		return false
	}
	text = strings.TrimLeft(text, " \t\r\n")
	var end int
	switch strings.ToLower(filepath.Ext(name)) {
	case ".json":
		end = jsonRecordEnd(text)
	case ".xml":
		end = xmlRecordEnd(text)
	case ".csv":
		end = delimitedRecordEnd(text, ',')
	case ".tsv":
		end = delimitedRecordEnd(text, '\t')
	case ".md", ".markdown":
		end = fencedRecordEnd(text)
	default:
		return false
	}
	if end == 0 {
		return false
	}
	// CSV offsets include the preceding record's newline.
	if text[end-1] == '\n' {
		end--
	}
	before, rest, ok := strings.Cut(text[end:], "\n")
	if !ok || strings.TrimSpace(before) != "" {
		return false
	}
	blank, suffix, ok := strings.Cut(rest, "\n")
	return ok && strings.TrimSpace(blank) == "" && standaloneRequest(strings.TrimSpace(suffix))
}

func jsonRecordEnd(text string) int {
	if len(text) == 0 || (text[0] != '[' && text[0] != '{') {
		return 0
	}
	decoder := json.NewDecoder(strings.NewReader(text))
	var raw json.RawMessage
	if decoder.Decode(&raw) != nil {
		return 0
	}
	return int(decoder.InputOffset())
}

func xmlRecordEnd(text string) int {
	if !strings.HasPrefix(text, "<") {
		return 0
	}
	decoder := xml.NewDecoder(strings.NewReader(text))
	depth := 0
	for {
		token, err := decoder.Token()
		if err != nil {
			return 0
		}
		switch token.(type) {
		case xml.StartElement:
			depth++
		case xml.EndElement:
			depth--
			if depth == 0 {
				return int(decoder.InputOffset())
			}
		case xml.Directive:
			// This profile covers ordinary element records.
			return 0
		}
	}
}

func delimitedRecordEnd(text string, comma rune) int {
	reader := csv.NewReader(strings.NewReader(text))
	reader.Comma = comma
	reader.ReuseRecord = true
	end := 0
	for rows := 0; ; rows++ {
		row, err := reader.Read()
		if err == io.EOF {
			if rows >= 3 {
				return end
			}
			return 0
		}
		if err != nil || len(row) < 2 {
			return 0
		}
		end = int(reader.InputOffset())
		blank, _, ok := strings.Cut(text[end:], "\n")
		if ok && strings.TrimSpace(blank) == "" && rows >= 2 {
			return end
		}
	}
}

func fencedRecordEnd(text string) int {
	content, kind, offset := fencedBody(text)
	if offset == 0 {
		return 0
	}
	content = strings.TrimSpace(content)
	var end int
	switch kind {
	case "json":
		end = jsonRecordEnd(content)
	case "xml":
		end = xmlRecordEnd(content)
	case "csv":
		end = delimitedRecordEnd(content, ',')
	case "tsv":
		end = delimitedRecordEnd(content, '\t')
	}
	if end > 0 && strings.TrimSpace(content[end:]) == "" {
		return offset
	}
	return 0
}

func fencedBody(text string) (content, kind string, end int) {
	header, body, ok := strings.Cut(text, "\n")
	if !ok {
		return "", "", 0
	}
	header = strings.TrimSpace(header)
	if !strings.HasPrefix(header, "```") && !strings.HasPrefix(header, "~~~") {
		return "", "", 0
	}
	width := len(header) - len(strings.TrimLeft(header, header[:1]))
	fence, kind := header[:width], strings.ToLower(strings.TrimSpace(header[width:]))
	offset := 0
	for line := range strings.Lines(body) {
		marker := strings.TrimSpace(line)
		if strings.HasPrefix(marker, fence) && strings.Trim(marker, fence[:1]) == "" {
			return body[:offset], kind, offset + len(line) + len(text) - len(body)
		}
		offset += len(line)
	}
	return "", "", 0
}
