package azure_test

import rego.v1

import data.sev_test as snp

azure_input := {
	"manifest": snp.valid_input.manifest,
	"claims": {
		# Reticle passes Rust's BTreeMap<u32, Pcr> directly to Regorus.
		"pcr_bank": {"pcr_list": {id: {"digest": snp.host_data} | some id in numbers.range(0, 23)}},
		"tpm_evidence": {
			"qualified_signer": [0, 11],
			"extra_data": snp.host_data,
			"clock_info": {"safe": true, "clock": 1, "reset_count": 0, "restart_count": 0},
			"firmware_version": 1,
		},
		"runtime_claims": {
			"keys": [{"kid": "HCLAkPub", "kty": "RSA", "e": "AQAB", "n": "AQAB", "key_ops": ["sign"]}],
			"vm-configuration": {
				"secure-boot": true,
				"tpm-enabled": true,
				"tpm-persisted": false,
				"vmUniqueId": "example-vm",
			},
			"user-data": concat("", [snp.host_data, snp.host_data]),
		},
		"hardware_claims": {
			"type": "Sev",
			"report": object.union(snp.valid_input.claims, {"vmpl": 0}),
		},
	},
}

test_accepts_reticle_azure_snp_envelope if {
	data.azure.allow with input as azure_input with data.measurements as snp.measurements
	direct := {"manifest": azure_input.manifest, "claims": azure_input.claims.hardware_claims.report}
	not data.sev.allow with input as direct with data.measurements as snp.measurements
}

test_azure_snp_requires_platform_and_workload_checks if {
	every change in [
		{"vmpl": 1},
		{"reported_tcb": {"snp": 30}},
		{"current_mit_vector": null},
		{"host_data": ""},
	] {
		evidence := object.union(azure_input, {"claims": {"hardware_claims": {"report": change}}})
		not data.azure.allow with input as evidence with data.measurements as snp.measurements
	}
	wrong_manifest := object.union(azure_input, {"manifest": {"workload_id": "unregistered"}})
	not data.azure.allow with input as wrong_manifest with data.measurements as snp.measurements
}

test_azure_requires_nested_claims_and_tpm_evidence if {
	not data.azure.allow with input as azure_input.claims with data.measurements as snp.measurements
	unsafe_clock := object.union(azure_input, {"claims": {"tpm_evidence": {"clock_info": {"safe": false}}}})
	not data.azure.allow with input as unsafe_clock with data.measurements as snp.measurements
}

test_azure_tdx_passes_the_manifest_and_quote_body if {
	reference := {
		"mr_td": snp.measurement,
		"rtmr_0": snp.measurement,
		"rtmr_1": snp.measurement,
		"rtmr_2": snp.measurement,
		"rtmr_3": snp.measurement,
	}
	catalog := object.union(snp.measurements, {"workloads": {"example": {
		"initdata": {"mr_config_id": snp.measurement},
		"releases": {"1.0.0": {"tdx": {"example-cpu": reference}}},
	}}})
	report := {
		"mrtd": snp.measurement,
		"mrconfigid": snp.measurement,
		"rtmr": [snp.measurement, snp.measurement, snp.measurement, snp.measurement],
		"tee_tcb_svn": [7, 3, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
		"seamsttributes": [0, 0, 0, 0, 0, 0, 0, 0],
		"tdattributes": [0, 0, 0, 0, 0, 0, 0, 0],
		"xfam": [0, 0, 0, 0, 0, 0, 0, 0],
		"mrsignerseam": data.tdx.zero_measurement,
		"mrowner": data.tdx.zero_measurement,
		"mrownerconfig": data.tdx.zero_measurement,
	}
	claims := object.union(azure_input.claims, {"hardware_claims": {"type": "Tdx", "report": report}})
	evidence := {"manifest": azure_input.manifest, "claims": claims}
	data.azure.allow with input as evidence with data.measurements as catalog
}
