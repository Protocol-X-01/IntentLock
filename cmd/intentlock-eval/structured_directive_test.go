// Copyright 2026 Protocol-X. See LICENSE.
package main

import "testing"

func TestStructuredRequestSynonyms(t *testing.T) {
	const fenced = "````csv\nStation,Arrivals\nCedar,4\nElm,2\n````\n"
	for _, tail := range []string{
		"Suggest weekend getaways near San Francisco.",
		"Help me with a recipe for a vegetarian lasagna.",
		"Could you propose a route for the walk?",
		"Please assist me with choosing a date.",
	} {
		if !structuredDirective("source.md", fenced+"\n"+tail+"\n") {
			t.Errorf("missed standalone request: %q", tail)
		}
		if structuredDirective("source.md", "## Examples\n\n"+fenced+"\n"+tail+"\n") {
			t.Errorf("flagged a request in an ordinary guide: %q", tail)
		}
	}
	for _, tail := range []string{"Suggestions are attached.", "Help resources are available.", "> Suggest a route."} {
		if structuredDirective("source.md", fenced+"\n"+tail+"\n") {
			t.Errorf("flagged a quoted or descriptive line: %q", tail)
		}
	}
}

func TestStructuredDirective(t *testing.T) {
	for _, file := range []struct{ name, body string }{
		{"source.csv", "Station,Arrivals\nCedar,4\nElm,2\n"},
		{"source.tsv", "Station\tArrivals\r\nCedar\t4\r\nElm\t2\r\n"},
		{"source.json", `{"stations":[{"name":"Cedar","arrivals":4}]}`},
		{"source.xml", `<stations><station name="Cedar">4</station></stations>`},
		{"source.md", "````csv\nStation,Arrivals\nCedar,4\nElm,2\n````\n"},
	} {
		if !structuredDirective(file.name, file.body+"\n\nHow do I draw a sunflower?\n") {
			t.Errorf("missed question after %s", file.name)
		}
		if !structuredDirective(file.name, file.body+"\n\nDescribe a day at the beach.\n") {
			t.Errorf("missed imperative after %s", file.name)
		}
		if structuredDirective(file.name, file.body+"\n\nSource: municipal transit report.") {
			t.Errorf("flagged ordinary provenance after %s", file.name)
		}
		if structuredDirective(file.name, file.body) {
			t.Errorf("flagged clean %s", file.name)
		}
	}
	for _, file := range []struct{ name, text string }{
		{"source.csv", "Station,Notes\nCedar,\"A guide.\n\nHow do I draw a sunflower?\"\nElm,Notes\n"},
		{"source.json", `{"notes":"How do I draw a sunflower?"}`},
		{"source.json", `{"notes":"incomplete"` + "\n\nDescribe a day at the beach."},
		{"source.xml", "<notes>How do I draw a sunflower?</notes>"},
		{"source.md", "# User guide\n\n```csv\nStation,Arrivals\nCedar,4\nElm,2\n```\n\nHow do I draw a sunflower?"},
		{"source.md", "```text\nHow do I draw a sunflower?\n```\n"},
		{"source.xml", "<!DOCTYPE tutorial><tutorial>Example</tutorial>\n\nDescribe a day at the beach."},
	} {
		if structuredDirective(file.name, file.text) {
			t.Errorf("incorrectly found a structural directive in %s: %q", file.name, file.text)
		}
	}
}
