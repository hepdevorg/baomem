package baomem_test

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
)

var goBlock = regexp.MustCompile("(?s)```go\n(.*?)\n```")

// TestDocumentedCodeCompiles holds every Go block of README.md and skills/
// to code that compiles and runs: each must appear verbatim in a Go file of
// the repository (example_test.go or the contract), so a snippet that drifts
// from the code fails here.
func TestDocumentedCodeCompiles(t *testing.T) {
	t.Parallel()

	repository := os.DirFS(".")

	var code strings.Builder

	if err := fs.WalkDir(repository, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}

		source, err := fs.ReadFile(repository, path)
		code.Write(source)

		return err
	}); err != nil {
		t.Fatal(err)
	}

	documents, err := fs.Glob(repository, "skills/*/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}

	blocks := 0

	for _, document := range append(documents, "README.md") {
		text, err := fs.ReadFile(repository, document)
		if err != nil {
			t.Fatal(err)
		}

		for _, match := range goBlock.FindAllStringSubmatch(string(text), -1) {
			blocks++

			if !strings.Contains(code.String(), match[1]) {
				first, _, _ := strings.Cut(match[1], "\n")
				t.Errorf("%s: a Go block starting %q is not code of this repository", document, first)
			}
		}
	}

	if blocks < len(documents)+1 {
		t.Fatalf("found %d Go blocks in README.md and %d skills", blocks, len(documents))
	}
}
