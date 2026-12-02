package genfix

import (
	"strings"
	"testing"

	"go-scan-compliance/internal/benchmark"
)

func TestValidateUniqueRuleNumbersAcceptsUniqueRules(t *testing.T) {
	rules := []benchmark.Rule{{Number: "1.1.1"}, {Number: "1.1.2"}, {Number: "2.1.1"}}
	if err := validateUniqueRuleNumbers(rules); err != nil {
		t.Fatalf("validateUniqueRuleNumbers: %v", err)
	}
}

func TestValidateUniqueRuleNumbersRejectsDuplicates(t *testing.T) {
	rules := []benchmark.Rule{{Number: "2.1.1"}, {Number: "1.1.1"}, {Number: "2.1.1"}, {Number: "1.1.1"}}
	err := validateUniqueRuleNumbers(rules)
	if err == nil {
		t.Fatal("validateUniqueRuleNumbers succeeded, want duplicate error")
	}
	if !strings.Contains(err.Error(), "duplicate rule numbers") {
		t.Fatalf("error = %v, want duplicate rule numbers", err)
	}
	if !strings.Contains(err.Error(), "1.1.1") || !strings.Contains(err.Error(), "2.1.1") {
		t.Fatalf("error does not list duplicate numbers: %v", err)
	}
}
