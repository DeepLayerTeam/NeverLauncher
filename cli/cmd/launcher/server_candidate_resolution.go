package main

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// Resolve the same upstream selector as the client installer, without running a
// client or treating the metadata as an approved server distribution.
func resolveServerCandidate(ctx context.Context, client *http.Client, loader, mc, selector string) (map[string]any, error) {
	support, ok := loaderGASupport0180(loader, mc)
	if !ok || selector != "latest-stable" || support.Loader != loader || support.MinecraftVersion != mc {
		return nil, fmt.Errorf("unsupported candidate identity: %s/%s/%s", loader, mc, selector)
	}
	var resolved, source, digest string
	var err error
	switch loader {
	case "fabric", "quilt":
		base := defaultFabricMetaBase
		if loader == "quilt" {
			base = defaultQuiltMetaBase
		}
		var entry loaderMetaEntry
		entry, source, digest, err = resolveMetaLoaderVersionWithEvidence(ctx, client, loader, base, mc, selector)
		resolved = entry.Loader.Version
	case "forge", "neoforge":
		resolved, _, source, digest, err = resolveForgeLikeVersionWithEvidence(ctx, client, loader, mc, selector, "")
	}
	if err != nil {
		return nil, err
	}
	if err := validateForgeLikeVersionToken0272(resolved); err != nil {
		return nil, err
	}
	return map[string]any{"kind": "server-candidate-resolution-not-certification", "loader": loader, "minecraft": mc, "selector": selector, "loaderVersion": resolved, "sourceURL": source, "sourceSha256": digest, "javaMajor": support.JavaMajor}, nil
}

func handleServerCandidateResolution(args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	report, err := resolveServerCandidate(ctx, &http.Client{Timeout: 45 * time.Second}, flagValue(args, "--loader", ""), flagValue(args, "--minecraft", ""), flagValue(args, "--loader-version", "latest-stable"))
	if err != nil {
		return err
	}
	printJSON(report)
	return nil
}
