package ubuntu2204

import (
	_ "embed"
)

// ProbeScript is the embedded read-only probe for this benchmark target.
//
//go:embed probe.sh
var ProbeScript string
