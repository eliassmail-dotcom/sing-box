package rule

import (
	"context"
	"path/filepath"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service/filemanager"
)

// A tag is an identifier, not a path component supplied by a subscription.
// Explicitly configured paths retain their existing semantics; only expansion
// of the tag placeholder rejects path syntax, on every platform.
func expandRuleSetPath(path, tag string) (string, error) {
	if !strings.Contains(path, C.RuleSetTagPlaceholder) {
		return path, nil
	}
	if tag == "" || strings.TrimRight(tag, " .") == "" || strings.ContainsAny(tag, "/\\:\x00") || strings.HasSuffix(tag, ".") || strings.HasSuffix(tag, " ") {
		return "", E.New("rule-set tag cannot be used as a path component")
	}
	return strings.ReplaceAll(path, C.RuleSetTagPlaceholder, tag), nil
}

func safeRuleSetPath(ctx context.Context, path, tag string) (string, error) {
	expanded, err := expandRuleSetPath(path, tag)
	if err != nil {
		return "", err
	}
	return filepath.Abs(filemanager.BasePath(ctx, expanded))
}
