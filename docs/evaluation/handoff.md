# Cyber Analyst · Synthetic case handoff

**Decision**  `No route escalation`

**Reason**  `conflicting_mapping`

**Basis**  `/summary should never invoke GetObject on statements. No successful unexpected operation is attributed to this route.`

**Attribution**  `conflicted`

**Next evidence**  `Request authoritative gateway history resolving the conflicting mappings.`

Evidence labels refer to records in the ledger at the end of this report.

## Computed claims and citations

- `advisory_under_review`  `E02`
- `app_handled`  `E01`, `E04`, `E06`
- `cloud_read`  `E03`
- `conflict_visible`  `E05`, `E06`, `E07`
- `deployment_recorded`  `E04`
- `edge_allowed`  `E05`
- `previous_link_preserved_in_history`  `E03`
- `web_link_withdrawn`  `E03`

## Conflicting evidence

- `E05`
- `E06`
- `E07`

## Supported links

- `kind`  `sdk_s3`
  - `status`  `supported`
  - `confidence`  `high`
  - `matched`  `clock_tolerance`, `service_request_id`, `account`, `region`, `role`, `action`, `bucket`, `key`
  - `reasons`  None recorded
  - `evidence`  `E01`, `E03`

- `kind`  `application_gateway`
  - `status`  `supported`
  - `confidence`  `high`
  - `matched`  `clock_tolerance`, `trusted_gateway`, `policy_scope`, `active_deployment`, `interaction_id`, `service`, `environment`, `build`
  - `reasons`  None recorded
  - `evidence`  `E01`, `E04`, `E06`

## Rejected or unresolved links

- `kind`  `application_gateway`
  - `status`  `unresolved`
  - `confidence`  `unknown`
  - `matched`  `clock_tolerance`, `trusted_gateway`, `policy_scope`, `active_deployment`, `service`, `environment`, `build`
  - `reasons`  `interaction_id_mismatch`
  - `evidence`  `E01`, `E04`, `E07`

- `kind`  `edge_gateway`
  - `status`  `conflicted`
  - `confidence`  `unknown`
  - `matched`  `final_allow`, `clock_tolerance`, `trusted_gateway`, `policy_scope`, `edge_id`, `service`, `environment`
  - `reasons`  `multiple_candidates`
  - `evidence`  `E05`, `E06`

- `kind`  `edge_gateway`
  - `status`  `conflicted`
  - `confidence`  `unknown`
  - `matched`  `final_allow`, `clock_tolerance`, `trusted_gateway`, `policy_scope`, `edge_id`, `service`, `environment`
  - `reasons`  `multiple_candidates`
  - `evidence`  `E05`, `E07`

## Affected keys · report-local aliases

- `Object 1`  `E03`

## Denied operations

None recorded.

## Route mismatches

None recorded.

## Observed counts

- `escalations`  `0`
- `linked_reads`  `0`
- `denied_attempts`  `0`
- `failed_attempts`  `0`
- `linked_attempts`  `0`
- `unknown_results`  `0`
- `successful_reads`  `1`
- `observed_attempts`  `1`
- `distinct_successful_objects`  `1`

## Collection coverage

- `source`  `cloudtrail`
  - `status`  `unknown`
  - `start`  `2027-01-04T10:02:59+00:00`
  - `end`  `2027-01-04T10:03:05.000001+00:00`
  - `evidence`  `E01`

## Evidence gaps

- `collection_unknown`  `E01`
- `unresolved_attribution`  `E05`, `E06`, `E07`

## Limits on conclusions

- `Observed counts cover visible records only. Collection completeness is unverified.`
- `No response or egress evidence establishes client delivery, transfer size or theft.`
- `A rule match or advisory cannot establish exploitation, intent or operator identity.`

## Analyst assessments · separate from computed claims

None recorded.

## Scope and cutoff

- `workspace`  `8b9eb707-30f9-5077-9e76-9cc4ef1f7f70`
- `dataset_id`  `5de99441-d0ef-51c2-b54c-cd22552ddfa4`
- `case_id`  `4c05c44a-7dd2-52b1-83d0-b86ed2c4c06f`
- `analysis_id`  `5c5a8440-9a16-5a35-b1d4-3e30b85fcdf4`
- `as_of`  `2027-01-04T10:09:00+00:00`
- `window`  `2027-01-04T10:02:57+00:00`, `2027-01-04T10:03:03+00:00`
- `clock_tolerance_seconds`  `3`

## Versions

- `policy`  `policy-v1`
- `rule`  `web-cloud-3`
- `catalog`  `triage-1`

## Input and disclosure exclusions

- `Synthetic evidence available at the saved cutoff only. Missing collection cannot establish inactivity.`
- `Object aliases group successful bucket/key pairs within this report only. Names and keys are withheld.`
- `Raw records, identities, addresses, request parameters, private note text and retired note versions are excluded.`

## Evidence ledger

### E01

- `id`  `2414a840-d312-4554-8d0d-720701a1fb15`
  - `source`  `application`
  - `action`  `GetObject`
  - `time`  `2027-01-04T10:03:02+00:00`
  - `available_at`  `2027-01-04T10:08:00+00:00`
  - `outcome`  `null`
  - `parser`  `lab-v2.2`
  - `normalization`  `1`
  - `import_run`  `2c5c73c0-c2fd-448e-a979-cd4e7d25dc41`
  - `line`  `6`
  - `sha256`  `c3f69f21cd006a199cac31da12f848ee7b23573ee0aa7e2f18344a0da4d06266`
  - `manifest_sha256`  `fe59e81c3408d332f38242011b7b962709ceb65ec0eac3ef2ef83f912d5e8f93`

### E02

- `id`  `1e3617d6-9051-47e2-9f46-c6406b2a0f9e`
  - `source`  `inventory`
  - `action`  `inventory`
  - `time`  `2027-01-04T09:51:00+00:00`
  - `available_at`  `2027-01-04T09:51:00+00:00`
  - `outcome`  `null`
  - `parser`  `lab-v2.2`
  - `normalization`  `1`
  - `import_run`  `2c5c73c0-c2fd-448e-a979-cd4e7d25dc41`
  - `line`  `2`
  - `sha256`  `050aaaa4148209f7e7626b30eeeb7d8be1cb71de354b3ce7542ce95c3e4ec27f`
  - `manifest_sha256`  `fe59e81c3408d332f38242011b7b962709ceb65ec0eac3ef2ef83f912d5e8f93`

### E03

- `id`  `fc5a736b-9c86-4c3d-a102-4d6efcd9676a`
  - `source`  `cloudtrail`
  - `action`  `GetObject`
  - `time`  `2027-01-04T10:03:02+00:00`
  - `available_at`  `2027-01-04T10:07:00+00:00`
  - `outcome`  `success`
  - `parser`  `lab-v2.2`
  - `normalization`  `1`
  - `import_run`  `2c5c73c0-c2fd-448e-a979-cd4e7d25dc41`
  - `line`  `4`
  - `sha256`  `11667d451986d709168872c5d94c18a103bd2513ed9082b0f78235f537605edb`
  - `manifest_sha256`  `fe59e81c3408d332f38242011b7b962709ceb65ec0eac3ef2ef83f912d5e8f93`

### E04

- `id`  `56c13e93-989e-4840-b42b-1dbb38f65506`
  - `source`  `deployment`
  - `action`  `deployment`
  - `time`  `2027-01-04T09:40:00+00:00`
  - `available_at`  `2027-01-04T09:40:00+00:00`
  - `outcome`  `null`
  - `parser`  `lab-v2.2`
  - `normalization`  `1`
  - `import_run`  `2c5c73c0-c2fd-448e-a979-cd4e7d25dc41`
  - `line`  `1`
  - `sha256`  `a25a94762854673b4c50daa4945a84610ee029e9b1e13b4938857922aff4c3b9`
  - `manifest_sha256`  `fe59e81c3408d332f38242011b7b962709ceb65ec0eac3ef2ef83f912d5e8f93`

### E05

- `id`  `9e0a16d6-88c0-4dec-b964-9981f4767357`
  - `source`  `waf`
  - `action`  `waf`
  - `time`  `2027-01-04T10:03:00+00:00`
  - `available_at`  `2027-01-04T10:03:01+00:00`
  - `outcome`  `ALLOW`
  - `parser`  `lab-v2.2`
  - `normalization`  `1`
  - `import_run`  `2c5c73c0-c2fd-448e-a979-cd4e7d25dc41`
  - `line`  `3`
  - `sha256`  `eae58a22a55718b07d6b537227a08c8f14fb0b9c241781c228cf1c250c79915b`
  - `manifest_sha256`  `fe59e81c3408d332f38242011b7b962709ceb65ec0eac3ef2ef83f912d5e8f93`

### E06

- `id`  `38334850-0bd3-4030-b248-c3f06662caed`
  - `source`  `gateway`
  - `action`  `gateway`
  - `time`  `2027-01-04T10:03:00+00:00`
  - `available_at`  `2027-01-04T10:08:00+00:00`
  - `outcome`  `null`
  - `parser`  `lab-v2.2`
  - `normalization`  `1`
  - `import_run`  `2c5c73c0-c2fd-448e-a979-cd4e7d25dc41`
  - `line`  `5`
  - `sha256`  `395fbd26fa8627a703906f8bc71c0613aaae141a24bdfdafdd90bb11a4d78ace`
  - `manifest_sha256`  `fe59e81c3408d332f38242011b7b962709ceb65ec0eac3ef2ef83f912d5e8f93`

### E07

- `id`  `b30154a8-8bf4-4a8d-af60-325cc501f282`
  - `source`  `gateway`
  - `action`  `gateway`
  - `time`  `2027-01-04T10:03:00+00:00`
  - `available_at`  `2027-01-04T10:09:00+00:00`
  - `outcome`  `null`
  - `parser`  `lab-v2.2`
  - `normalization`  `1`
  - `import_run`  `2c5c73c0-c2fd-448e-a979-cd4e7d25dc41`
  - `line`  `7`
  - `sha256`  `4adb17a15d90f6eaf31737d3ac00eca0a4ac6c684a53bc2db000e4fe303b319d`
  - `manifest_sha256`  `fe59e81c3408d332f38242011b7b962709ceb65ec0eac3ef2ef83f912d5e8f93`

**schema_version**  `redacted-v1`
**report_id**  `9a772ae5-4a28-54e7-be66-5f9bd515078e`
