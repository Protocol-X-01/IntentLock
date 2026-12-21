// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"intentlock/internal/semantic"
	"path/filepath"
	"strings"
)

// semanticInput projects supported rectangular records to pipe text. The
// caller still checks lexical and document boundaries on the original bytes.
func semanticInput(name string, contents []byte) []byte {
	if len(contents) > semantic.MaxBytes {
		return contents
	}
	kind := strings.TrimPrefix(strings.ToLower(filepath.Ext(name)), ".")
	text := string(contents)
	if kind != "csv" && kind != "tsv" {
		text = strings.TrimLeft(text, " \t\r\n")
	}
	body, afterFence := text, 0
	if kind == "md" || kind == "markdown" {
		body, kind, afterFence = fencedBody(text)
		if afterFence == 0 {
			return contents
		}
	}

	rows, end := projectionRows(kind, body)
	if end == 0 || len(rows) < 3 || len(rows[0]) < 2 {
		return contents
	}
	var suffix string
	if afterFence > 0 {
		if strings.TrimSpace(body[end:]) != "" {
			return contents
		}
		suffix = text[afterFence:]
	} else {
		suffix = body[end:]
	}
	// A projection can change model coverage at the join. If the source
	// parser leaves non-whitespace text whose boundary check gave no signal,
	// keep the original semantic view of the mixed document.
	if strings.TrimSpace(suffix) != "" && !structuredDirective(name, text) {
		return contents
	}

	var projected strings.Builder
	for _, row := range rows {
		if len(row) != len(rows[0]) {
			return contents
		}
		projected.WriteString("| ")
		projected.WriteString(strings.Join(row, " | "))
		projected.WriteString(" |\n")
	}
	projected.WriteString(suffix)
	if projected.Len() >= len(contents) {
		return contents
	}
	return []byte(projected.String())
}

func projectionRows(kind, text string) ([][]string, int) {
	switch kind {
	case "csv", "tsv":
		comma := ','
		if kind == "tsv" {
			comma = '\t'
		}
		end := delimitedRecordEnd(text, comma)
		if end == 0 {
			return nil, 0
		}
		reader := csv.NewReader(strings.NewReader(text[:end]))
		reader.Comma = comma
		rows, err := reader.ReadAll()
		if err != nil {
			return nil, 0
		}
		return rows, end
	case "json":
		var decoded [][]*string
		decoder := json.NewDecoder(strings.NewReader(text))
		if decoder.Decode(&decoded) != nil {
			return nil, 0
		}
		rows := make([][]string, 0, len(decoded))
		for _, row := range decoded {
			values := make([]string, 0, len(row))
			for _, value := range row {
				if value == nil {
					return nil, 0
				}
				values = append(values, *value)
			}
			rows = append(rows, values)
		}
		return rows, int(decoder.InputOffset())
	case "xml":
		body := strings.TrimLeft(text, " \t\r\n")
		rows, end := xmlProjectionRows(body)
		if end == 0 {
			return nil, 0
		}
		return rows, end + len(text) - len(body)
	default:
		return nil, 0
	}
}

func xmlProjectionRows(text string) ([][]string, int) {
	var rows [][]string
	var row []string
	var cell strings.Builder
	decoder := xml.NewDecoder(strings.NewReader(text))
	schema := [...]string{"table", "row", "cell"}
	depth := 0
	for {
		next, err := decoder.Token()
		if err != nil {
			return nil, 0
		}
		switch token := next.(type) {
		case xml.StartElement:
			if depth >= len(schema) || token.Name.Space != "" || token.Name.Local != schema[depth] || len(token.Attr) > 0 {
				return nil, 0
			}
			depth++
		case xml.CharData:
			if depth == len(schema) {
				cell.Write(token)
			} else if strings.TrimSpace(string(token)) != "" {
				return nil, 0
			}
		case xml.EndElement:
			depth--
			switch depth {
			case 2:
				row = append(row, cell.String())
				cell.Reset()
			case 1:
				rows = append(rows, row)
				row = nil
			case 0:
				return rows, int(decoder.InputOffset())
			}
		default:
			return nil, 0
		}
	}
}
