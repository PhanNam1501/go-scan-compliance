package remediation

import (
	"embed"
	"io/fs"
	"os"
	"path/filepath"
)

//go:embed skills
var skillsFS embed.FS

// copySkills writes the embedded agent skills into <dir>/.devin/skills/ so the
// devin CLI running with dir as its workspace discovers them as project skills.
func copySkills(dir string) error {
	return fs.WalkDir(skillsFS, "skills", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel("skills", path)
		if err != nil {
			return err
		}
		target := filepath.Join(dir, ".devin", "skills", rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := skillsFS.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
}
