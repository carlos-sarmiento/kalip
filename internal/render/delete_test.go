package render

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestYAMLIncludeDeleteRemovesInheritedKeys(t *testing.T) {
	response, _, err := renderYAMLIncludeFixture(t, `
keep: 1
gone: 2
nested:
  stay: a
  drop: b
`, `
gone: !kalip/delete
nested:
  drop: !kalip/delete
`)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := yaml.Unmarshal(response.Body, &got); err != nil {
		t.Fatal(err)
	}
	if _, ok := got["gone"]; ok {
		t.Fatalf("gone survived: %s", response.Body)
	}
	nested := got["nested"].(map[string]any)
	if _, ok := nested["drop"]; ok || nested["stay"] != "a" || got["keep"] != 1 {
		t.Fatalf("got %s", response.Body)
	}
	if strings.Contains(string(response.Body), "!kalip/") {
		t.Fatalf("directive leaked:\n%s", response.Body)
	}
}

func TestYAMLDeleteErrors(t *testing.T) {
	_, _, err := renderYAMLIncludeFixture(t, "keep: 1\n", "missing: !kalip/delete\n")
	assertYAMLErrorContains(t, err, "found no key to delete")

	_, _, err = renderYAMLIncludeFixture(t, "keep: 1\n", "fresh:\n  inner: !kalip/delete\n")
	assertYAMLErrorContains(t, err, "found no key to delete")

	_, _, err = renderYAMLIncludeFixture(t, "keep: 1\n", "keep: !kalip/delete 5\n")
	assertYAMLErrorContains(t, err, "takes no value")

	_, _, err = renderYAMLIncludeFixture(t, "items: !kalip/append-array [a]\n", "items:\n  - !kalip/delete\n")
	assertYAMLErrorContains(t, err, "valid only as a mapping value")

	_, _, err = renderYAMLIncludeFixture(t, "m: {a: 1}\n", "m: !kalip/overwrite-map\n  a: !kalip/delete\n")
	assertYAMLErrorContains(t, err, "not allowed inside")

	_, _, err = renderYAMLIncludeFixture(t, "anchor: &a {x: 1}\nuse: *a\n", "anchor: !kalip/delete\n")
	assertYAMLErrorContains(t, err, "aliased or anchored")

	// Without an include there is nothing to delete from.
	_, _, err = renderYAMLFixture(t, "a: 1\nb: !kalip/delete\n", "")
	assertYAMLErrorContains(t, err, "valid only as a mapping value merged over an existing key")
}

func TestApplyPatchSemantics(t *testing.T) {
	var base yaml.Node
	if err := yaml.Unmarshal([]byte("a: 1\nl: [x]\nm: {k: v, d: 1}\n"), &base); err != nil {
		t.Fatal(err)
	}
	patch, err := ParsePatch([]byte("a: 2\nl: !kalip/append-array [y]\nm:\n  d: !kalip/delete\nn: new\n"))
	if err != nil {
		t.Fatal(err)
	}
	merged, err := ApplyPatch(base.Content[0], patch)
	if err != nil {
		t.Fatal(err)
	}
	out, err := yaml.Marshal(merged)
	if err != nil {
		t.Fatal(err)
	}
	want := "a: 2\nl: [x, y]\nm: {k: v}\nn: new\n"
	if string(out) != want {
		t.Fatalf("merged =\n%s\nwant\n%s", out, want)
	}
	if strings.Contains(string(out), "!kalip/") {
		t.Fatal("directive leaked")
	}
	// The base is untouched.
	if again, _ := yaml.Marshal(base.Content[0]); string(again) != "a: 1\nl: [x]\nm: {k: v, d: 1}\n" {
		t.Fatalf("base mutated: %s", again)
	}
	// Patch-mode policy comes from the patch, not an (impossible) base tag.
	plain, _ := ParsePatch([]byte("l: [y]\n"))
	if _, err := ApplyPatch(base.Content[0], plain); err == nil || !strings.Contains(err.Error(), "on the patch array") {
		t.Fatalf("collision: %v", err)
	}
}

func TestParsePatchRejectsNonJSONAndMultipleDocuments(t *testing.T) {
	for patch, want := range map[string]string{
		"":                   "empty",
		"a: 1\n---\nb: 2\n":  "exactly one",
		"a: !!binary aGk=\n": "JSON-compatible",
		"a: .nan\n":          "NaN",
		"a: !custom 1\n":     "JSON-compatible",
		"? [a]\n: 1\n":       "keys must be strings",
		"a: 1\na: 2\n":       "duplicate",
	} {
		if _, err := ParsePatch([]byte(patch)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParsePatch(%q) = %v, want %q", patch, err, want)
		}
	}
	old := MaxPatchBytes
	MaxPatchBytes = 4
	defer func() { MaxPatchBytes = old }()
	if _, err := ParsePatch([]byte("a: 12345\n")); err == nil || !strings.Contains(err.Error(), "maximum size") {
		t.Errorf("size limit: %v", err)
	}
}
