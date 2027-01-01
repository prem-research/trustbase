# Client::attest_quote supplies {manifest, claims} after Rust verifies the quote
# and its manifest-bound nonce. Quote body fields live directly under input.claims;
# newer clients also supply verified qe_identity and tcb_info collateral there.
# PodManifest has no tee_type; Client::attest selects this policy for TDX.
#
# ClientBuilder loads https://trustbase.prem.io/measurements.json into
# data.measurements. Require the named workload/release and its TDX
# measurements; missing references and revoked Init-Data deny access.
# The manifest selects reference values, while the quote must prove a match.
# This admits any matching workload/release in the catalog. Add an explicit
# workload/version allowlist if the caller requires a narrower selection.
package tdx

import rego.v1

workload := data.measurements.workloads[input.manifest.workload_id]
reference := workload.releases[input.manifest.podvm_version].tdx

# Platform baseline retained from the original demo. Tune these independently
# of workload measurements for the platforms your deployment supports.
tee_tcb_svn_min := [7, 3, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

# Intel TDX standard collateral served by Prem PCCS uses evaluation data number 20.
tcb_evaluation_data_number_min := 20
tdattributes_allowed := [0, 0, 0, 16, 0, 0, 0, 0]
xfam_allowed := [231, 2, 6, 0, 0, 0, 0, 0]
zero_measurement := "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"

default allow := false

allow if {
	data.measurements.schema_version == 1
	initdata_not_revoked
	measurements_match
	debug_disabled
	svn_at_least(tee_tcb_svn_min, input.claims.tee_tcb_svn)
	collateral_evaluation_numbers_ok
	seam_attributes_zero
	hex_equal(zero_measurement, input.claims.mrsignerseam)
	hex_equal(zero_measurement, input.claims.mrowner)
	hex_equal(zero_measurement, input.claims.mrownerconfig)
	bytes_within_mask(tdattributes_allowed, input.claims.tdattributes)
	bytes_within_mask(xfam_allowed, input.claims.xfam)
}

# @premai/reticle 0.6.2 on npm still spells it seamsttributes.
seam_attributes_zero if input.claims.seamattributes == [0, 0, 0, 0, 0, 0, 0, 0]

seam_attributes_zero if input.claims.seamsttributes == [0, 0, 0, 0, 0, 0, 0, 0]

# Legacy Reticle clients supplied neither collateral object. Once either key
# appears, both verified objects must provide a valid evaluation data number.
collateral_evaluation_numbers_ok if {
	is_object(input.claims)
	keys := object.keys(input.claims)
	not "qe_identity" in keys
	not "tcb_info" in keys
}

collateral_evaluation_numbers_ok if {
	evaluation_number_at_least_minimum(input.claims.qe_identity.tcbEvaluationDataNumber)
	evaluation_number_at_least_minimum(input.claims.tcb_info.tcbEvaluationDataNumber)
}

evaluation_number_at_least_minimum(number) if {
	is_number(number)
	number >= tcb_evaluation_data_number_min
	floor(number) == number
}

# References are keyed by host processor; one record must match in full.
measurements_match if {
	is_object(reference)
	is_array(input.claims.rtmr)
	count(input.claims.rtmr) == 4
	some processor, expected in reference
	hex_equal(expected.mr_td, input.claims.mrtd)
	hex_equal(expected.rtmr_0, input.claims.rtmr[0])
	hex_equal(expected.rtmr_1, input.claims.rtmr[1])
	hex_equal(expected.rtmr_2, input.claims.rtmr[2])

	# Bind the selected workload's init-data to the measured configuration.
	hex_equal(workload.initdata.mr_config_id, input.claims.mrconfigid)
}

# Revocations identify Init-Data by digest, even if registered under another ID.
# Rust omits an empty revoked list when serializing the catalog into Rego.
initdata_not_revoked if {
	hex_string(workload.initdata.sha256, 64)
	revoked := object.get(data.measurements, "revoked", [])
	is_array(revoked)
	every entry in revoked {
		hex_string(entry.sha256, 64)
		lower(entry.sha256) != lower(workload.initdata.sha256)
	}
}

# MRSEAM and RTMR[3] have no entries in the current measurements schema.
# This demo leaves them unpinned; add deployment-specific checks if needed.
debug_disabled if bits.and(input.claims.tdattributes[0], 1) == 0

# All measurement comparisons are mandatory. Malformed references never match.
hex_equal(expected, actual) if {
	hex_string(expected, 96)
	hex_string(actual, 96)
	lower(expected) == lower(actual)
}

hex_string(value, length) if {
	is_string(value)
	count(value) == length
	regex.match("^[0-9a-fA-F]+$", value)
}

svn_at_least(minimum, actual) if {
	byte_array(actual, count(minimum))
	every i, minimum_byte in minimum {
		actual[i] >= minimum_byte
	}
}

bytes_within_mask(allowed, actual) if {
	byte_array(actual, count(allowed))
	every i, byte in actual {
		bits.and(byte, bits.xor(allowed[i], 255)) == 0
	}
}

byte_array(value, length) if {
	is_array(value)
	count(value) == length
	every byte in value {
		is_number(byte)
		byte >= 0
		byte <= 255
		floor(byte) == byte
	}
}
