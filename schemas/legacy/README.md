# Verifier-only historical schemas

`measurements-v1.schema.json` is the exact pre-processor-keyed public catalog
schema from Trustbase revision
`9d2af26c66859e4126bd17facccc202df7234aef` (SHA-256
`b40943529fcc6869fe4496bba4b56412b33e5879cbf92acd6e6c7dbad50e10a4`).
It was also frozen into the published v1.1.1 and v1.1.2 input archives.

This schema is never copied into newly resolved snapshots. Only an archived
measurements schema byte-identical to this trusted file selects the historical
reader, including its flat TDX references and legacy-only PodVM catalog rules.
The subsequently introduced processor catalog schema must be absent; mixing
legacy and processor-keyed snapshot profiles is rejected.

Pre-overlap processor-keyed releases use the current catalog rules and cannot
carry previous Init-Data. `PRE_OVERLAP_SCHEMA_DIGESTS` pins their original
measurements, admission, and manifest schemas from the v1.1.13 source revision
`a25ee5e03d1ed1727302f20a245e551b251dd133`. The admission and manifest pins also
apply to flat-TDX releases. Other archived schemas must match current trusted
bytes.

Do not relax these checks to accept arbitrary archive-supplied schemas. Preserve
signature, frozen-inventory, schema, and exact regenerated-catalog verification
when adding another historical format.
