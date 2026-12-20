# SEV-SNP policy, queried as data.sev.allow.
# Reticle supplies {manifest: PodManifest, claims: SevClaims} after verifying
# the SEV quote, certificate chain, and manifest-bound nonce. PodManifest
# contains workload_id and podvm_version; it has no tee_type field.
#
# ClientBuilder loads https://trustbase.prem.io/measurements.json into
# data.measurements. Require both the launch measurement for the selected
# workload/release and the same workload's non-revoked Init-Data host_data.
package sev

import rego.v1

workload := data.measurements.workloads[input.manifest.workload_id]
reference := workload.releases[input.manifest.podvm_version].snp

# Keyed by the signed physical CPU family, model, and stepping.
# AMD-SB-3059 gives the SNP SVNs and mitigation bits (stored here as masks).
# AMD-SB-3061 gives the microcode revisions; the report carries the low byte.
tcb_minimum := {
	[25, 1, 1]: {"snp": 31, "microcode": 225, "mitigation_mask": 256},   # Milan B1
	[25, 1, 2]: {"snp": 31, "microcode": 78, "mitigation_mask": 256},    # Milan B2
	[25, 17, 1]: {"snp": 30, "microcode": 91, "mitigation_mask": 64},   # Genoa B1
	[25, 17, 2]: {"snp": 30, "microcode": 91, "mitigation_mask": 64},   # Genoa B2
	[25, 160, 2]: {"snp": 30, "microcode": 31, "mitigation_mask": 64},  # Bergamo/Siena A2
	[26, 2, 1]: {"snp": 8, "microcode": 118, "mitigation_mask": 4096},  # Turin C1
	[26, 17, 0]: {"snp": 8, "microcode": 103, "mitigation_mask": 4096}, # Turin Dense B0
}

default allow := false

allow if {
	allow_at_vmpl(1)
}

# Direct SNP attestation uses VMPL 1; Azure checks its paravisor at VMPL 0.
allow_at_vmpl(expected_vmpl) if {
	data.measurements.schema_version == 1
	initdata_not_revoked
	input.claims.vmpl == expected_vmpl
	tcb_ok
	input.claims.policy.debug_allowed == false
	input.claims.policy.migrate_ma_allowed == false
	hex_equal(workload.initdata.host_data, input.claims.host_data, 64)
	measurement_matches
}

tcb_ok if {
	claims := input.claims
	cpuid := [claims.cpuid_fam_id, claims.cpuid_mod_id, claims.cpuid_step]
	minimum := tcb_minimum[cpuid]
	svn_at_least(claims.reported_tcb.snp, minimum.snp)
	svn_at_least(claims.reported_tcb.microcode, minimum.microcode)
	mitigation_enabled(claims.launch_mit_vector, minimum.mitigation_mask)
	mitigation_enabled(claims.current_mit_vector, minimum.mitigation_mask)
}

svn_at_least(actual, minimum) if {
	is_number(actual)
	floor(actual) == actual
	actual >= minimum
	actual <= 255
}

mitigation_enabled(vector, mask) if {
	is_number(vector)
	floor(vector) == vector
	vector >= 0
	vector <= 18446744073709551615
	# Test the bit without converting the unsigned vector to a signed integer.
	vector % (2 * mask) >= mask
}

# SNP references are keyed by virtual CPU model, which is distinct from the
# attested physical CPU. Accept any listed measurement for this workload/release.
measurement_matches if {
	is_object(reference)
	some model, expected in reference
	hex_equal(expected, input.claims.measurement, 96)
}

# Revocations identify Init-Data by digest, even if registered under another ID.
# Rust omits an empty revoked list when serializing the catalog into Rego.
# Reject malformed lists or digests instead of silently skipping entries.
initdata_not_revoked if {
	hex_string(workload.initdata.sha256, 64)
	revoked := object.get(data.measurements, "revoked", [])
	is_array(revoked)
	every entry in revoked {
		hex_string(entry.sha256, 64)
		lower(entry.sha256) != lower(workload.initdata.sha256)
	}
}

# Require complete hexadecimal values; absent or malformed values never match.
hex_equal(expected, actual, length) if {
	hex_string(expected, length)
	hex_string(actual, length)
	lower(expected) == lower(actual)
}

hex_string(value, length) if {
	is_string(value)
	count(value) == length
	regex.match("^[0-9a-fA-F]+$", value)
}

# This policy accepts any matching catalog workload/release that passes the
# platform checks above. Add an explicit workload/version allowlist if needed.
# Catalog revocations apply to the snapshot fetched at ClientBuilder::build;
# this policy cannot enforce catalog freshness or AMD certificate revocation.
