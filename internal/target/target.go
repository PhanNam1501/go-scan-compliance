// Package target resolves the conventional on-disk layout for one benchmark
// target (e.g. ubuntu_22.04). Every command takes --benchmark as a NAME and
// resolves inputs/outputs through here instead of hardcoding paths.
package target

import "path/filepath"

// Paths is the resolved layout for one benchmark target.
type Paths struct {
	XML       string // benchmarks/<name>/benchmark.xml
	ConfigDir string // benchmarks/<name>/ (conflicts.yml, policy.yml)
	FixesDir  string // fixes/<name>/
	AuditDir  string // audits/<name>/
}

// Resolve maps a benchmark name to its conventional paths.
func Resolve(name string) Paths {
	return Paths{
		XML:       filepath.Join("benchmarks", name, "benchmark.xml"),
		ConfigDir: filepath.Join("benchmarks", name),
		FixesDir:  filepath.Join("fixes", name),
		AuditDir:  filepath.Join("audits", name),
	}
}
