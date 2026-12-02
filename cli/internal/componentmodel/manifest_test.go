package componentmodel

import (
	"encoding/json"
	"testing"
)

func TestManifestFilePathJSONRoundTrip(t *testing.T) {
	const path = "libraries/example.jar"
	input := ManifestFile{Path: path, Size: 42, Required: true}
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if string(fields["path"]) != `"libraries/example.jar"` {
		t.Fatalf("missing canonical path: %s", raw)
	}
	var output ManifestFile
	if err := json.Unmarshal(raw, &output); err != nil {
		t.Fatal(err)
	}
	if output.Path != path || output.Size != 42 || !output.Required {
		t.Fatalf("round trip: %+v", output)
	}
}
