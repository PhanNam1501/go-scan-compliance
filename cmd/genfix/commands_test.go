package genfix

import "testing"

func TestParseWorkersCommand(t *testing.T) {
	tests := []struct {
		line      string
		wantDelta int
		wantQuery bool
		wantOK    bool
	}{
		{"workers", 0, true, true},
		{"workers +3", 3, false, true},
		{"workers -2", -2, false, true},
		{"  workers   +4  ", 4, false, true},
		{"workers 0", 0, false, false},
		{"workers abc", 0, false, false},
		{"workers +", 0, false, false},
		{"workers +1 extra", 0, false, false},
		{"hello", 0, false, false},
		{"", 0, false, false},
		{"worker +2", 0, false, false},
	}
	for _, tt := range tests {
		delta, query, ok := parseWorkersCommand(tt.line)
		if delta != tt.wantDelta || query != tt.wantQuery || ok != tt.wantOK {
			t.Errorf("parseWorkersCommand(%q) = (%d, %v, %v), want (%d, %v, %v)",
				tt.line, delta, query, ok, tt.wantDelta, tt.wantQuery, tt.wantOK)
		}
	}
}
