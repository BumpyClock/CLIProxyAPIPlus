package auth

import (
	"maps"
	"slices"
	"strings"

	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// Older SDK callers may still send the fork's request exclusion key on the wire.
const legacyRequestExcludedAuthIDsMetadataKey = "request_excluded_auth_ids"

func extractExcludedAuthIDs(meta map[string]any) map[string]struct{} {
	excluded := make(map[string]struct{})
	for _, key := range []string{ExcludedAuthIDsMetadataKey, legacyRequestExcludedAuthIDsMetadataKey} {
		switch ids := meta[key].(type) {
		case []string:
			for _, id := range ids {
				excluded[id] = struct{}{}
			}
		case []any:
			for _, value := range ids {
				if id, ok := value.(string); ok {
					excluded[id] = struct{}{}
				}
			}
		case map[string]struct{}:
			maps.Copy(excluded, ids)
		case map[string]bool:
			for id, enabled := range ids {
				if enabled {
					excluded[id] = struct{}{}
				}
			}
		}
	}
	return excluded
}

func withExcludedAuthIDs(opts cliproxyexecutor.Options, tried map[string]struct{}) cliproxyexecutor.Options {
	if len(tried) == 0 {
		return opts
	}
	excluded := extractExcludedAuthIDs(opts.Metadata)
	maps.Copy(excluded, tried)
	meta := make(map[string]any, len(opts.Metadata)+1)
	maps.Copy(meta, opts.Metadata)
	delete(meta, legacyRequestExcludedAuthIDsMetadataKey)
	meta[ExcludedAuthIDsMetadataKey] = excluded
	opts.Metadata = meta
	return opts
}

func withHomeExcludedAuthIDs(opts cliproxyexecutor.Options, tried map[string]struct{}) cliproxyexecutor.Options {
	excluded := extractExcludedAuthIDs(opts.Metadata)
	maps.Copy(excluded, tried)
	ids := homeExcludedAuthIDList(excluded)
	meta := make(map[string]any, len(opts.Metadata)+1)
	maps.Copy(meta, opts.Metadata)
	delete(meta, legacyRequestExcludedAuthIDsMetadataKey)
	if len(ids) == 0 {
		delete(meta, ExcludedAuthIDsMetadataKey)
	} else {
		meta[ExcludedAuthIDsMetadataKey] = ids
	}
	opts.Metadata = meta
	return opts
}

func homeExcludedAuthIDsFromMetadata(meta map[string]any) []string {
	return homeExcludedAuthIDList(extractExcludedAuthIDs(meta))
}

func homeExcludedAuthIDList(excluded map[string]struct{}) []string {
	normalized := make(map[string]struct{}, len(excluded))
	for id := range excluded {
		if id = strings.TrimSpace(id); id != "" {
			normalized[id] = struct{}{}
		}
	}
	return slices.Sorted(maps.Keys(normalized))
}
