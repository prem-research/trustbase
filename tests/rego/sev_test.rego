# Run with: opa test policies tests/rego
package sev_test

import rego.v1

host_data := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
measurement := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
measurements := {
	"schema_version": 1,
	"workloads": {
		"example": {
			"initdata": {"host_data": host_data, "sha256": host_data},
			"releases": {"1.0.0": {"snp": {"EPYC-v4": measurement}}},
		},
	},
}

valid_input := {
	"manifest": {"workload_id": "example", "podvm_version": "1.0.0"},
	"claims": {
		"vmpl": 1,
		"cpuid_fam_id": 25,
		"cpuid_mod_id": 1,
		"cpuid_step": 1,
		"reported_tcb": {"snp": 31, "microcode": 225},
		"current_tcb": {"snp": 32, "microcode": 226},
		"launch_mit_vector": 256,
		"current_mit_vector": 257,
		"policy": {"debug_allowed": false, "migrate_ma_allowed": false},
		"host_data": host_data,
		"measurement": measurement,
	},
}

test_accepts_each_supported_stepping_at_its_floor if {
	every row in [
		[25, 1, 1, 31, 225, 256],
		[25, 1, 2, 31, 78, 256],
		[25, 17, 1, 30, 91, 64],
		[25, 17, 2, 30, 91, 64],
		[25, 160, 2, 30, 31, 64],
		[26, 2, 1, 8, 118, 4096],
		[26, 17, 0, 8, 103, 4096],
	] {
		claims := object.union(valid_input.claims, {
			"cpuid_fam_id": row[0],
			"cpuid_mod_id": row[1],
			"cpuid_step": row[2],
			"reported_tcb": {"snp": row[3], "microcode": row[4]},
			"launch_mit_vector": row[5],
			"current_mit_vector": row[5],
		})
		evidence := {"manifest": valid_input.manifest, "claims": claims}
		data.sev.allow with input as evidence with data.measurements as measurements
	}
}

test_accepts_newer_tcb_and_unsigned_vectors if {
	evidence := object.union(valid_input, {"claims": {
		"reported_tcb": {"snp": 32, "microcode": 226},
		"launch_mit_vector": 18446744073709551615,
	}})
	data.sev.allow with input as evidence with data.measurements as measurements
}

test_rejects_bad_tcb_and_mitigation_claims if {
	every change in [
		{"reported_tcb": {"snp": 30}},
		{"reported_tcb": {"microcode": 224}},
		{"reported_tcb": {"snp": "31"}},
		{"reported_tcb": {"microcode": 225.5}},
		{"reported_tcb": {"snp": 256}},
		{"cpuid_step": 0},
		{"launch_mit_vector": 512},
		{"launch_mit_vector": -1},
		{"current_mit_vector": 255},
		{"current_mit_vector": null},
	] {
		evidence := object.union(valid_input, {"claims": change})
		not data.sev.allow with input as evidence with data.measurements as measurements
	}
	evidence := {"manifest": valid_input.manifest, "claims": object.remove(valid_input.claims, {"cpuid_step"})}
	not data.sev.allow with input as evidence with data.measurements as measurements
}
