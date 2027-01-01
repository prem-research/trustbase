package tdx_test

import rego.v1

import data.tdx

measurement := "111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111"
zero_measurement := "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"

catalog := {
	"schema_version": 1,
	"workloads": {
		"example": {
			"initdata": {
				"sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"mr_config_id": measurement,
			},
			"releases": {"v0.3.21": {"tdx": {"granite-rapids-a06d1": {
				"mr_td": measurement,
				"rtmr_0": measurement,
				"rtmr_1": measurement,
				"rtmr_2": measurement,
			}}}},
		},
	},
}

quote_body := {
	"tee_tcb_svn": [7, 3, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
	"seamattributes": [0, 0, 0, 0, 0, 0, 0, 0],
	"tdattributes": [0, 0, 0, 16, 0, 0, 0, 0],
	"xfam": [231, 2, 6, 0, 0, 0, 0, 0],
	"mrsignerseam": zero_measurement,
	"mrowner": zero_measurement,
	"mrownerconfig": zero_measurement,
	"mrtd": measurement,
	"mrconfigid": measurement,
	"rtmr": [measurement, measurement, measurement, zero_measurement],
}

allowed_with(collateral) if {
	quote_input := {
		"manifest": {"workload_id": "example", "podvm_version": "v0.3.21"},
		"claims": object.union(quote_body, collateral),
	}
	tdx.allow with input as quote_input with data.measurements as catalog
}

collateral(qe_number, tcb_number) := {
	"qe_identity": {"tcbEvaluationDataNumber": qe_number},
	"tcb_info": {"tcbEvaluationDataNumber": tcb_number},
}

test_legacy_quote_without_collateral_is_allowed if allowed_with({})

test_collateral_at_or_above_minimum_is_allowed if {
	allowed_with(collateral(20, 20))
	allowed_with(collateral(22, 23))
}

test_either_collateral_number_below_minimum_is_denied if {
	not allowed_with(collateral(19, 20))
	not allowed_with(collateral(20, 19))
}

test_partial_collateral_is_denied if {
	valid := collateral(20, 20)
	not allowed_with({"qe_identity": valid.qe_identity})
	not allowed_with({"tcb_info": valid.tcb_info})
	not allowed_with({"qe_identity": {}, "tcb_info": {}})
}

test_malformed_collateral_is_denied if {
	not allowed_with({"qe_identity": null, "tcb_info": null})
	not allowed_with(collateral(null, 20))
	not allowed_with(collateral(20, "20"))
	not allowed_with(collateral(20.5, 20))
}

# What @premai/reticle 0.6.2 sends today: no collateral and the old spelling.
npm_062_body := object.union(
	object.remove(quote_body, {"seamattributes"}),
	{"seamsttributes": [0, 0, 0, 0, 0, 0, 0, 0]},
)

allowed_body(body) if {
	quote_input := {"manifest": {"workload_id": "example", "podvm_version": "v0.3.21"}, "claims": body}
	tdx.allow with input as quote_input with data.measurements as catalog
}

test_npm_062_quote_is_allowed if allowed_body(npm_062_body)

test_seam_attributes_must_be_zero if {
	not allowed_body(object.union(quote_body, {"seamattributes": [1, 0, 0, 0, 0, 0, 0, 0]}))
	not allowed_body(object.union(npm_062_body, {"seamsttributes": [1, 0, 0, 0, 0, 0, 0, 0]}))
	not allowed_body(object.remove(quote_body, {"seamattributes"}))
}
