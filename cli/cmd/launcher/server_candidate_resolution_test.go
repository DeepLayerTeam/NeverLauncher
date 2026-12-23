package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type candidateTransport func(*http.Request) (*http.Response, error)

func (f candidateTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestServerCandidateResolution(t *testing.T) {
	for _, tc := range []struct{ loader, host, body, want string }{
		{"fabric", "meta.fabricmc.net", `[{"loader":{"version":"0.18.0","maven":"net.fabricmc:fabric-loader:0.18.0","stable":true}}]`, "0.18.0"},
		{"quilt", "meta.quiltmc.org", `[{"loader":{"version":"0.30.0","maven":"org.quiltmc:quilt-loader:0.30.0"}}]`, "0.30.0"},
		{"forge", "maven.minecraftforge.net", `<metadata><versioning><versions><version>1.21.1-52.0.1</version></versions></versioning></metadata>`, "52.0.1"},
		{"neoforge", "maven.neoforged.net", `<metadata><versioning><versions><version>21.1.105</version></versions></versioning></metadata>`, "21.1.105"},
	} {
		t.Run(tc.loader, func(t *testing.T) {
			client := &http.Client{Transport: candidateTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Scheme != "https" || r.URL.Host != tc.host {
					t.Fatalf("unexpected upstream %s", r.URL)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tc.body)), Header: make(http.Header), Request: r}, nil
			})}
			got, err := resolveServerCandidate(context.Background(), client, tc.loader, "1.21.1", "latest-stable")
			if err != nil {
				t.Fatal(err)
			}
			if got["loaderVersion"] != tc.want || got["sourceSha256"] != sha256HexBytes([]byte(tc.body)) || got["javaMajor"] != 21 || got["kind"] != "server-candidate-resolution-not-certification" {
				t.Fatalf("bad result %+v", got)
			}
		})
	}
	for _, x := range [][3]string{{"vanilla", "1.21.1", "latest-stable"}, {"fabric", "invalid", "latest-stable"}, {"fabric", "1.21.1", "latest"}} {
		if _, err := resolveServerCandidate(context.Background(), nil, x[0], x[1], x[2]); err == nil {
			t.Fatal("accepted invalid identity", x)
		}
	}
}
