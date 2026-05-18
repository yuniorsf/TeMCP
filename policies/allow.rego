package terraform.authz

import rego.v1

# Top-level allow rule: permit the plan only when there are no violations.
# This file aggregates decisions from all other policy files in this bundle.
default allow := false

allow if {
    count(violations) == 0
}
