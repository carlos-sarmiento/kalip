package sopsedit_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/carlos-sarmiento/kalip/internal/sopsedit"
	"github.com/carlos-sarmiento/kalip/internal/vault"
)

// fixture encrypts plaintext with a throwaway age key using the real sops and
// age-keygen binaries. CI installs both; the test skips without them.
type fixture struct {
	t      *testing.T
	dir    string
	key    string
	editor vault.Editor
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	for _, bin := range []string{"sops", "age-keygen"} {
		if _, err := exec.LookPath(bin); err != nil {
			if os.Getenv("KALIP_REQUIRE_SOPS") != "" {
				t.Fatalf("%s is required: %v", bin, err)
			}
			t.Skipf("%s not installed", bin)
		}
	}
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key.txt")
	if out, err := exec.Command("age-keygen", "-o", keyFile).CombinedOutput(); err != nil {
		t.Fatalf("age-keygen: %v %s", err, out)
	}
	key, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	// Ambient keys must not be what makes the test pass.
	t.Setenv("SOPS_AGE_KEY_FILE", "")
	t.Setenv("SOPS_AGE_KEY", "")
	return &fixture{t: t, dir: dir, key: string(key), editor: vault.NewEditor(vault.NewSOPSLoader(nil).WithAgeKey(string(key)))}
}

func (f *fixture) recipient() string {
	scanner := bufio.NewScanner(strings.NewReader(f.key))
	for scanner.Scan() {
		if line := scanner.Text(); strings.HasPrefix(line, "# public key: ") {
			return strings.TrimPrefix(line, "# public key: ")
		}
	}
	f.t.Fatal("no public key")
	return ""
}

func (f *fixture) encrypt(name, plaintext string) []byte {
	f.t.Helper()
	path := filepath.Join(f.dir, name)
	if err := os.WriteFile(path, []byte(plaintext), 0o600); err != nil {
		f.t.Fatal(err)
	}
	cmd := exec.Command("sops", "--config", os.DevNull, "--encrypt", "--in-place", "--age", f.recipient(), path)
	if out, err := cmd.CombinedOutput(); err != nil {
		f.t.Fatalf("encrypt: %v %s", err, out)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		f.t.Fatal(err)
	}
	return body
}

func (f *fixture) decrypt(name string, body []byte) string {
	f.t.Helper()
	path := filepath.Join(f.dir, "out-"+name)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		f.t.Fatal(err)
	}
	cmd := exec.Command("sops", "--decrypt", "--output-type", "json", path)
	cmd.Env = append(os.Environ(), "SOPS_AGE_KEY="+f.key)
	out, err := cmd.Output()
	if err != nil {
		f.t.Fatalf("decrypt result: %v", err)
	}
	return string(bytes.Join(bytes.Fields(out), nil))
}

func (f *fixture) apply(name string, original []byte, patch string) (sopsedit.Result, error) {
	return sopsedit.Apply(context.Background(), f.editor, name, original, []byte(patch))
}

const base = `db:
  user: alice
  password: s3cret
api_token: tok
hosts:
  - a
  - b
nested:
  keep: 1
  drop: x
`

func encLines(body []byte) map[string]bool {
	lines := map[string]bool{}
	for _, line := range strings.Split(string(body), "\n") {
		if strings.Contains(line, "ENC[") && !strings.Contains(line, "mac:") {
			lines[strings.TrimSpace(line)] = true
		}
	}
	return lines
}

func TestApplySetAddDeleteKeepsUntouchedCiphertext(t *testing.T) {
	f := newFixture(t)
	original := f.encrypt("a.sops.yaml", base)
	result, err := f.apply("a.sops.yaml", original, `
db:
  password: n3w
added:
  token: t
nested:
  drop: !kalip/delete
api_token: !kalip/delete
`)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Changed {
		t.Fatal("Changed = false")
	}
	got := f.decrypt("a.sops.yaml", result.Content)
	want := `{"db":{"user":"alice","password":"n3w"},"hosts":["a","b"],"nested":{"keep":1},"added":{"token":"t"}}`
	if got != want {
		t.Fatalf("decrypted = %s\nwant %s", got, want)
	}
	before, after := encLines(original), encLines(result.Content)
	for _, line := range []string{"user:", "- ENC", "keep:"} {
		found := false
		for l := range before {
			if strings.HasPrefix(l, line) {
				found = true
				if !after[l] {
					t.Errorf("untouched ciphertext changed: %s", l)
				}
			}
		}
		if !found {
			t.Fatalf("fixture lacks %s", line)
		}
	}
	paths := []string{}
	for _, c := range result.Changes {
		paths = append(paths, c.Action+" "+c.Path)
	}
	if strings.Join(paths, ",") != "set /db/password,delete /api_token,delete /nested/drop,set /added" {
		t.Fatalf("changes = %v", paths)
	}
}

func TestApplyArrayDirectivesComeFromPatch(t *testing.T) {
	f := newFixture(t)
	original := f.encrypt("b.sops.yaml", base)
	if _, err := f.apply("b.sops.yaml", original, "hosts: [c]\n"); err == nil || !strings.Contains(err.Error(), "on the patch array") {
		t.Fatalf("collision without directive: %v", err)
	}
	result, err := f.apply("b.sops.yaml", original, "hosts: !kalip/append-array [c]\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := f.decrypt("b.yaml", result.Content); !strings.Contains(got, `"hosts":["a","b","c"]`) {
		t.Fatalf("append: %s", got)
	}
	result, err = f.apply("b.sops.yaml", original, "hosts: !kalip/overwrite-array [z]\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := f.decrypt("b2.yaml", result.Content); !strings.Contains(got, `"hosts":["z"]`) {
		t.Fatalf("overwrite shrink: %s", got)
	}
	result, err = f.apply("b.sops.yaml", original, "newlist: [1, {k: v}, [x]]\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := f.decrypt("b3.yaml", result.Content); !strings.Contains(got, `"newlist":[1,{"k":"v"},["x"]]`) {
		t.Fatalf("new list: %s", got)
	}
}

func TestApplyOverwriteMapAndArrayItemKindChange(t *testing.T) {
	f := newFixture(t)
	original := f.encrypt("c.sops.yaml", base)
	// The merge language never changes a value's kind implicitly.
	if _, err := f.apply("c.sops.yaml", original, "api_token: {now: map}\n"); err == nil || !strings.Contains(err.Error(), "structural type mismatch") {
		t.Fatalf("kind change: %v", err)
	}
	result, err := f.apply("c.sops.yaml", original, "nested: !kalip/overwrite-map {only: 2}\nhosts: !kalip/overwrite-array [{k: v}]\n")
	if err != nil {
		t.Fatal(err)
	}
	got := f.decrypt("c.yaml", result.Content)
	if !strings.Contains(got, `"nested":{"only":2}`) || !strings.Contains(got, `"hosts":[{"k":"v"}]`) {
		t.Fatalf("decrypted = %s", got)
	}
}

// A grant holder must not learn whether a guessed value is right: a right
// guess and a wrong one produce the same changed flag, change list, and kind
// of output (a re-encrypted value).
func TestApplyDoesNotRevealGuessedValues(t *testing.T) {
	f := newFixture(t)
	original := f.encrypt("d.sops.yaml", base)
	describe := func(patch string) (bool, string, []byte) {
		t.Helper()
		result, err := f.apply("d.sops.yaml", original, patch)
		if err != nil {
			t.Fatal(err)
		}
		paths := []string{}
		for _, c := range result.Changes {
			paths = append(paths, c.Action+" "+c.Path)
		}
		return result.Changed, strings.Join(paths, ","), result.Content
	}
	for _, pair := range [][2]string{
		{"db: {password: s3cret}\n", "db: {password: wrong}\n"},
		{"nested: {keep: 1.0}\n", "nested: {keep: 2}\n"},
		{"hosts: !kalip/overwrite-array [a, b]\n", "hosts: !kalip/overwrite-array [a, c]\n"},
		{"nested: !kalip/overwrite-map {keep: 1, drop: x}\n", "nested: !kalip/overwrite-map {keep: 1, drop: y}\n"},
	} {
		rightChanged, rightChanges, right := describe(pair[0])
		wrongChanged, wrongChanges, _ := describe(pair[1])
		if rightChanged != wrongChanged || rightChanges != wrongChanges || !rightChanged {
			t.Errorf("%q vs %q: changed %v/%v changes %q/%q", pair[0], pair[1], rightChanged, wrongChanged, rightChanges, wrongChanges)
		}
		if bytes.Equal(right, original) {
			t.Errorf("%q: right guess returned the original bytes (changed=%v changes=%q)", pair[0], rightChanged, rightChanges)
		}
	}
	// The correct guess still decrypts to the same document.
	result, err := f.apply("d.sops.yaml", original, "db: {password: s3cret}\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := f.decrypt("d.yaml", result.Content); !strings.Contains(got, `"password":"s3cret"`) {
		t.Fatalf("decrypted = %s", got)
	}
}

func TestApplyStructureOnlyPatchIsNoop(t *testing.T) {
	f := newFixture(t)
	original := f.encrypt("d2.sops.yaml", base)
	result, err := f.apply("d2.sops.yaml", original, "db: {}\n")
	if err != nil {
		t.Fatal(err)
	}
	if result.Changed || !bytes.Equal(result.Content, original) || len(result.Changes) != 0 {
		t.Fatalf("structure-only patch changed the file: %+v", result.Changes)
	}
}

func TestApplyJSONDocument(t *testing.T) {
	f := newFixture(t)
	original := f.encrypt("e.sops.json", `{"a":"x","b":{"c":"y"}}`)
	result, err := f.apply("e.sops.json", original, "b: {c: z}\nd: !kalip/delete\n")
	if err == nil || !strings.Contains(err.Error(), "no key to delete") {
		t.Fatalf("delete missing key: %v", err)
	}
	result, err = f.apply("e.sops.json", original, "b: {c: z}\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := f.decrypt("e.json", result.Content); got != `{"a":"x","b":{"c":"z"}}` {
		t.Fatalf("decrypted = %s", got)
	}
}

func TestApplyRejections(t *testing.T) {
	f := newFixture(t)
	original := f.encrypt("g.sops.yaml", base)
	cases := map[string]string{
		"sops: {x: 1}\n":                 "SOPS metadata",
		"big: 9007199254740993\n":        "2^53",
		"when: 2026-01-01\n":             "timestamps",
		"e: []\n":                        "empty array",
		"<<: {a: 1}\n":                   "merge keys",
		"x: &a 1\ny: *a\n":               "anchors",
		"x: !kalip/include other.yaml\n": "not allowed in a patch",
		"db: !kalip/delete gone\n":       "takes no value",
		"\"q\\\"k\": 1\n":                "quotes",
		"- 1\n":                          "must be a mapping",
		"db: [1]\n":                      "structural type mismatch",
	}
	for patch, want := range cases {
		_, err := f.apply("g.sops.yaml", original, patch)
		var userErr *sopsedit.Error
		if err == nil || !errors.As(err, &userErr) || !strings.Contains(err.Error(), want) {
			t.Errorf("patch %q: err = %v, want user error containing %q", patch, err, want)
		}
		if err != nil && (strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "alice")) {
			t.Errorf("patch %q leaked a value: %v", patch, err)
		}
	}
	if _, err := f.apply("plain.yaml", []byte("a: 1\n"), "a: 2\n"); err == nil || !strings.Contains(err.Error(), "not a SOPS document") {
		t.Errorf("plain file: %v", err)
	}
	if _, err := f.apply("x.env", original, "a: 2\n"); err == nil {
		t.Error("dotenv accepted")
	}
}
