package rule

import "testing"

func TestB111RuleSetPathTagExpansion(t *testing.T) {
	for _, tag := range []string{"../outside", "..\\outside", "/absolute", "C:drive", "C:\\absolute", ".", "..", "...", " ", "safe.", "safe ", "", "x\x00y"} {
		if _, err := expandRuleSetPath("rules/{tag}.srs", tag); err == nil {
			t.Errorf("unsafe tag accepted: %q", tag)
		}
	}
	for _, tag := range []string{"apple-domains", "telegram-ip", "Gemini Google", "Правила"} {
		got, err := expandRuleSetPath("rules/{tag}.srs", tag)
		if err != nil || got != "rules/"+tag+".srs" {
			t.Errorf("safe tag %q: %q, %v", tag, got, err)
		}
	}
	got, err := expandRuleSetPath("../explicit.srs", "../display-only")
	if err != nil || got != "../explicit.srs" {
		t.Fatalf("explicit path changed: %q, %v", got, err)
	}
}
