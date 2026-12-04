package facts

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

type Section struct {
	Output string
	RC     int
}

var (
	// @@key@@ — opens a new section
	sectionStartRe = regexp.MustCompile(`^@@[a-z0-9-]+@@$`)
	// @@rc=N@@ — closes the current section with its exit code
	rcRe = regexp.MustCompile(`^@@rc=([0-9]+)@@$`)
)

func ParseSections(r io.Reader) (map[string]Section, error) {
	sections := make(map[string]Section)

	var key string
	var buf strings.Builder
	sawEnd := false

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)

	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSuffix(scanner.Text(), "\r")

		switch {
		case line == "@@end@@":
			sawEnd = true

		case sectionStartRe.MatchString(line):
			if key != "" {
				return nil, fmt.Errorf("line %d: section %q opened before %q closed (missing @@rc=@@)", lineNo, line, key)
			}
			key = strings.Trim(line, "@")
			buf.Reset()

		case rcRe.MatchString(line):
			if key == "" {
				return nil, fmt.Errorf("line %d: @@rc=@@ outside any section", lineNo)
			}
			rc, _ := strconv.Atoi(rcRe.FindStringSubmatch(line)[1])
			sections[key] = Section{Output: buf.String(), RC: rc}
			key = ""

		default:
			if key != "" {
				buf.WriteString(line)
				buf.WriteByte('\n')
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read probe output: %w", err)
	}
	if !sawEnd {
		return nil, fmt.Errorf("probe output truncated: missing @@end@@")
	}
	if key != "" {
		return nil, fmt.Errorf("section %q never closed (missing @@rc=@@)", key)
	}
	return sections, nil

}
