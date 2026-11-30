package remediation

import (
	"embed"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
	"text/template"
)

// Every prompts/<mode>.tmpl is one genfix mode. Add a file to add a mode.
//
//go:embed prompts/*.tmpl
var promptFS embed.FS

// PromptData is what a prompt template can use: {{.Number}}, {{.Rule}}, {{.Level}}, {{.Solution}}.
type PromptData struct {
	Number   string
	Rule     string
	Level    string
	Solution string
}

// Modes lists the built-in prompt modes.
func Modes() []string {
	files, _ := promptFS.ReadDir("prompts")
	modes := make([]string, 0, len(files))
	for _, f := range files {
		modes = append(modes, strings.TrimSuffix(f.Name(), ".tmpl"))
	}
	sort.Strings(modes)
	return modes
}

// LoadPrompt returns the template from file if set, otherwise the built-in one for mode.
func LoadPrompt(mode, file string) (*template.Template, error) {
	var text []byte
	var err error
	if file != "" {
		text, err = os.ReadFile(file)
	} else {
		text, err = promptFS.ReadFile(path.Join("prompts", mode+".tmpl"))
		if err != nil {
			return nil, fmt.Errorf("unknown mode %q (available: %s)", mode, strings.Join(Modes(), ", "))
		}
	}
	if err != nil {
		return nil, err
	}
	t, err := template.New(mode).Option("missingkey=error").Parse(string(text))
	if err != nil {
		return nil, fmt.Errorf("parse prompt: %w", err)
	}
	// Fail now on unknown fields such as {{.Foo}} instead of on every rule.
	if err := t.Execute(new(strings.Builder), PromptData{}); err != nil {
		return nil, fmt.Errorf("prompt: %w", err)
	}
	return t, nil
}
