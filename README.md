# nano Behavioral Baselines (`baselines.main`)

First-party declarative continuous behavioral baseline packs for **nano SIEM** (`nano/spool`, OCSF 1.10).

## How delivery works

Baseline packs in `packs/*.yaml` are published through the signed **`baselines.main`** content channel on `app.nano.rs` (`api.nano.rs/api/content/v1/open/baselines.main/current`):

1. `nano-content-publisher` polls `nano-rs/baselines@main`, builds a deterministic Ed25519-signed `.nancontent` bundle, and publishes `current.json` to R2.
2. nano installs running `nano/spool` OCSF 1.10 subscribe to `baselines.main` automatically (and admins can trigger an on-demand pull via `POST /api/baselines/definitions/sync` or the **Baselines** settings UI).
3. Local tenant overrides (enable/disable, shadow mode, thresholds) are always preserved across syncs. New upstream `privileged: true` definitions delivered by automatic background sync start in shadow mode until reviewed or explicitly promoted.
4. Air-gapped or offline installs fall back cleanly to the bundled starter pack compiled into `nanosiem`.

## Included baseline packs

| Slug | Family | Mode | Privileged | Default Enabled | Default Shadow | OCSF Classes |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| `ad_workstation_lateral_logon` | `identity` | `categorical` | No | Yes | Yes | `3002` |
| `ci_github_secret_access` | `cloud_iam` | `categorical` | Yes | Yes | No | `6003` |
| `dns_txt_null_tunneling` | `network` | `rate_burst` | No | Yes | Yes | `4003` |
| `edr_lsass_process_access_actor` | `process` | `categorical` | Yes | Yes | Yes | `1007` |
| `email_outbound_recipient_burst` | `network` | `cardinality` | No | Yes | Yes | `4009` |
| `endpoint_driver_module_load_rare` | `process` | `categorical` | No | Yes | Yes | `1005` |
| `erp_sap_bulk_export` | `cloud_iam` | `volume` | No | No (opt-in) | Yes | `6003` |
| `gcp_bigquery_export_burst` | `cloud_iam` | `rate_burst` | No | No (opt-in) | Yes | `6003` |
| `idp_breakglass_admin_login` | `identity` | `categorical` | Yes | Yes | No | `3002` |
| `k8s_pod_exec_egress` | `process` | `categorical` | Yes | Yes | No | `6003` |
| `m365_mailbox_takeover` | `cloud_iam` | `categorical` | Yes | Yes | No | `6003` |
| `pam_vault_secret_retrieval_burst` | `identity` | `rate_burst` | No | No (opt-in) | Yes | `6003` |
| `s3_cross_account_exfil` | `cloud_iam` | `volume` | No | Yes | Yes | `6003` |
| `saas_file_exfil_burst` | `file` | `rate_burst` | No | Yes | Yes | `6006` |
| `saas_oauth_app_consent_rare` | `identity` | `categorical` | Yes | Yes | No | `3003`, `6003` |
| `slack_file_export_burst` | `file` | `rate_burst` | No | No (opt-in) | Yes | `6003`, `6006` |
| `snowflake_schema_fanout` | `cloud_iam` | `cardinality` | No | No (opt-in) | No | `6005`, `6003` |

## Authoring rules

- Every pack lives in `packs/<slug>.yaml` where `<slug>` matches `^[a-z][a-z0-9_]{1,62}$` and equals the YAML `slug` field.
- Do not place non-pack `.yaml`/`.yml` files outside hidden directories (such as `.github/`).
- Feedback-loop OCSF classes (`2004` Detection Finding and `2099` Behavior Deviation) are strictly forbidden in `spec.match.class_uids`.
- Always quote YAML literals that YAML 1.1/1.2 parsers treat as null or boolean (for example, `"NULL"`, `"YES"`, `"NO"`, `"1"`).
- Fallback field expressions use `|` with up to 6 dot-path branches (e.g. `resources.namespace|unmapped.k8s_namespace|unmapped.namespace`).
- `thresholds.min_active_days` may be `0` only when `privileged: true`; non-privileged definitions require `min_active_days >= 1`.

## Local validation

```bash
python3 scripts/validate_baselines.py
```

## License

Licensed under the [Detection Rule License (DRL) 1.1](LICENSE).
