package lab.gate

import rego.v1

default allow := false

allow if count(deny) == 0

# Helper: verified evidence records of a given kind
ev(kind) := [e |
	some e in input.evidence
	e.kind == kind
	e.verified == true
]

# Rule 1: no verified build-identity evidence
deny contains "no verified build-identity evidence" if {
	count(ev("build-identity")) == 0
}

# Rule 2: build-identity commit signature not verified
deny contains "build-identity: commit signature not verified" if {
	count(ev("build-identity")) > 0
	some e in ev("build-identity")
	e.predicate.signatureVerified == false
}

# Rule 3: build-identity belongs to different content
deny contains "build-identity belongs to different content" if {
	some e in ev("build-identity")
	e.predicate.tree != input.expected_tree
}

# Rule 4: no verified unit-test evidence
deny contains "no verified unit-test evidence" if {
	count(ev("unit-test")) == 0
}

# Rule 4: unit tests have failures
deny contains "unit-test: tests failed" if {
	count(ev("unit-test")) > 0
	some e in ev("unit-test")
	e.predicate.failed > 0
}

# Rule 5 (STAGING only): no verified security-scan evidence
deny contains "no verified security-scan evidence" if {
	input.stage == "STAGING"
	count(ev("security-scan")) == 0
}

# Rule 5 (STAGING only): security scan reports critical findings
deny contains "security-scan: critical findings found" if {
	input.stage == "STAGING"
	count(ev("security-scan")) > 0
	some e in ev("security-scan")
	e.predicate.critical > 0
}

# Rule 6 (PROD only): release approval
required_role := "Release Manager"

deny contains "no verified release-approval evidence" if {
	input.stage == "PROD"
	count(ev("release-approval")) == 0
}

deny contains msg if {
	input.stage == "PROD"
	count(ev("release-approval")) > 0
	count([a | some a in ev("release-approval"); a.predicate.role == required_role]) == 0
	msg := sprintf("no release-approval by a Release Manager (found roles: %v)", [[a.predicate.role | some a in ev("release-approval")]])
}
