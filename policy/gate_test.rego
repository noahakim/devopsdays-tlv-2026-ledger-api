package lab.gate_test

import rego.v1

# ---------------------------------------------------------------------------
# Shared base input: DEV stage, all evidence present and passing
# ---------------------------------------------------------------------------
base_input := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [
		{
			"kind": "build-identity",
			"verified": true,
			"signer": "mykey",
			"predicate": {"signatureVerified": true, "tree": "abc123"},
		},
		{
			"kind": "unit-test",
			"verified": true,
			"signer": "mykey",
			"predicate": {"failed": 0, "passed": 10},
		},
	],
}

# ---------------------------------------------------------------------------
# Rule 1: no verified build-identity
# ---------------------------------------------------------------------------
test_allow_with_build_identity if {
	data.lab.gate.allow with input as base_input
}

test_deny_no_build_identity if {
	inp := object.union(base_input, {"evidence": [
		e |
		some e in base_input.evidence
		e.kind != "build-identity"
	]})
	deny := data.lab.gate.deny with input as inp
	"no verified build-identity evidence" in deny
}

# ---------------------------------------------------------------------------
# Rule 2: commit signature not verified
# ---------------------------------------------------------------------------
test_allow_signature_verified if {
	data.lab.gate.allow with input as base_input
}

test_deny_signature_not_verified if {
	inp := object.union(base_input, {"evidence": [
		{"kind": "build-identity", "verified": true, "signer": "mykey", "predicate": {"signatureVerified": false, "tree": "abc123"}},
		{"kind": "unit-test", "verified": true, "signer": "mykey", "predicate": {"failed": 0, "passed": 10}},
	]})
	deny := data.lab.gate.deny with input as inp
	"build-identity: commit signature not verified" in deny
}

# ---------------------------------------------------------------------------
# Rule 3: tree mismatch
# ---------------------------------------------------------------------------
test_allow_tree_matches if {
	data.lab.gate.allow with input as base_input
}

test_deny_tree_mismatch if {
	inp := object.union(base_input, {"evidence": [
		{"kind": "build-identity", "verified": true, "signer": "mykey", "predicate": {"signatureVerified": true, "tree": "different-tree"}},
		{"kind": "unit-test", "verified": true, "signer": "mykey", "predicate": {"failed": 0, "passed": 10}},
	]})
	deny := data.lab.gate.deny with input as inp
	"build-identity belongs to different content" in deny
}

# ---------------------------------------------------------------------------
# Rule 4: unit-test evidence
# ---------------------------------------------------------------------------
test_allow_unit_tests_pass if {
	data.lab.gate.allow with input as base_input
}

test_deny_no_unit_test if {
	inp := object.union(base_input, {"evidence": [
		e |
		some e in base_input.evidence
		e.kind != "unit-test"
	]})
	deny := data.lab.gate.deny with input as inp
	"no verified unit-test evidence" in deny
}

test_deny_unit_tests_failed if {
	inp := object.union(base_input, {"evidence": [
		{"kind": "build-identity", "verified": true, "signer": "mykey", "predicate": {"signatureVerified": true, "tree": "abc123"}},
		{"kind": "unit-test", "verified": true, "signer": "mykey", "predicate": {"failed": 2, "passed": 8}},
	]})
	deny := data.lab.gate.deny with input as inp
	"unit-test: tests failed" in deny
}

# ---------------------------------------------------------------------------
# Rule 5: security-scan (STAGING only)
# ---------------------------------------------------------------------------
staging_base_input := object.union(base_input, {
	"stage": "STAGING",
	"evidence": [
		{"kind": "build-identity", "verified": true, "signer": "mykey", "predicate": {"signatureVerified": true, "tree": "abc123"}},
		{"kind": "unit-test", "verified": true, "signer": "mykey", "predicate": {"failed": 0, "passed": 10}},
		{"kind": "security-scan", "verified": true, "signer": "mykey", "predicate": {"critical": 0, "high": 2}},
	],
})

test_allow_staging_with_scan if {
	data.lab.gate.allow with input as staging_base_input
}

test_deny_staging_no_scan if {
	inp := object.union(staging_base_input, {"evidence": [
		e |
		some e in staging_base_input.evidence
		e.kind != "security-scan"
	]})
	deny := data.lab.gate.deny with input as inp
	"no verified security-scan evidence" in deny
}

test_deny_staging_critical_findings if {
	inp := object.union(staging_base_input, {"evidence": [
		{"kind": "build-identity", "verified": true, "signer": "mykey", "predicate": {"signatureVerified": true, "tree": "abc123"}},
		{"kind": "unit-test", "verified": true, "signer": "mykey", "predicate": {"failed": 0, "passed": 10}},
		{"kind": "security-scan", "verified": true, "signer": "mykey", "predicate": {"critical": 1, "high": 0}},
	]})
	deny := data.lab.gate.deny with input as inp
	"security-scan: critical findings found" in deny
}

# Rule 5 does NOT apply to DEV (scan not required)
test_allow_dev_without_scan if {
	data.lab.gate.allow with input as base_input
}
