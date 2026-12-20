package normalize

import (
	"strings"
	"testing"
	"unicode/utf8"
)

var fuzzSeeds = []string{
	"", "plain text", "%253Cscript%253E", "&#x3c;script&#62;", `\x3c<`,
	"%c0%ae%c0%ae/", "%u003c", "＜ｓｃｒｉｐｔ＞", "${${lower:j}ndi:ldap://x}",
	"${${::-j}${::-n}di:}", `..\..\windows`, "a//b/./c", "un/**/ion sel/*!50000ect*/",
	"s e l e c t", "dW5pb24gc2VsZWN0", "\x00​script", "İSTANBUL", "%", "%%", "&#",
}

// FuzzNormalize checks that Normalize does not panic and that its result
// has the form the signatures expect: lower case, no control characters,
// single spaces and no leading or trailing space. A result that breaks
// this could let a payload slip past the signatures.
func FuzzNormalize(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add(s, false)
		f.Add(s, true)
	}
	f.Fuzz(func(t *testing.T, s string, plusAsSpace bool) {
		out := Normalize(s, Options{PlusAsSpace: plusAsSpace})
		if out != CollapseSpaces(out) {
			t.Errorf("Normalize(%q) = %q: whitespace not collapsed", s, out)
		}
		if utf8.ValidString(out) && out != strings.ToLower(out) {
			t.Errorf("Normalize(%q) = %q: not lower case", s, out)
		}
		for _, r := range out {
			if r < 0x20 || r == 0x7f {
				t.Errorf("Normalize(%q) = %q: control character %U", s, out, r)
				break
			}
		}
		StripSQLComments(out)
		JoinSplitKeywords(out)
	})
}

// FuzzDecodeBase64 checks that DecodeBase64 does not panic and only returns
// valid UTF-8 text, as the signatures expect.
func FuzzDecodeBase64(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, d := range DecodeBase64(s) {
			if !utf8.ValidString(d) {
				t.Errorf("DecodeBase64(%q) returned invalid UTF-8 %q", s, d)
			}
		}
	})
}
