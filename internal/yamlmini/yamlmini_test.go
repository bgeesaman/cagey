package yamlmini

import (
	"reflect"
	"testing"
)

type sampleDoc struct {
	Version int               `yaml:"version"`
	Name    string            `yaml:"name"`
	Enabled bool              `yaml:"enabled"`
	Hosts   []string          `yaml:"hosts"`
	Labels  map[string]string `yaml:"labels,omitempty"`
	Items   []sampleItem      `yaml:"items"`
}

type sampleItem struct {
	ID      string   `yaml:"id"`
	Methods []string `yaml:"methods,omitempty"`
	Port    int      `yaml:"port,omitempty"`
}

func TestRoundTripMarshalUnmarshal(t *testing.T) {
	orig := sampleDoc{
		Version: 1,
		Name:    "cagey-project:alpha",
		Enabled: true,
		Hosts:   []string{"*.googleapis.com", "api.github.com"},
		Labels:  map[string]string{"env": "dev", "num": "123"},
		Items: []sampleItem{
			{ID: "r1", Methods: []string{"GET", "HEAD"}, Port: 443},
			{ID: "r2"},
		},
	}
	raw, err := Marshal(&orig)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	var got sampleDoc
	if err := Unmarshal(raw, &got); err != nil {
		t.Fatalf("Unmarshal(%s): %v", string(raw), err)
	}
	if !reflect.DeepEqual(got, orig) {
		t.Fatalf("mismatch:\ngot:  %#v\nwant: %#v\nyaml:\n%s", got, orig, string(raw))
	}
}

func TestParseFlowAndComments(t *testing.T) {
	src := `
# comment header
version: 1
name: 'hello ''cagey'''
enabled: yes
hosts: ["*.amazonaws.com", "github.com"] # trailing comment
items:
  - { id: "sigv4", methods: ["POST", "PUT"], port: 443 }
`
	var got sampleDoc
	if err := Unmarshal([]byte(src), &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if got.Name != "hello 'cagey'" || !got.Enabled || len(got.Hosts) != 2 || len(got.Items) != 1 {
		t.Fatalf("unexpected parsed result: %#v", got)
	}
	if got.Items[0].ID != "sigv4" || got.Items[0].Port != 443 {
		t.Fatalf("unexpected item: %#v", got.Items[0])
	}
}
