# GCP Cloud Run CCF Plugin

This plugin collects read-only Google Cloud Run service configuration, evaluates CCF Rego
policy bundles against it, and sends the resulting evidence back through the CCF agent.

The checks it supports, and the CIS Controls v8 safeguards they evidence, come from the signed-off
control mapping `cis-v8-cloudrun-control-mapping.md` (ticket folder `tickets/feat/gcp-cloudrun`).

## Supported resource families

The collector can evaluate policies for:

- Cloud Run services, including Cloud Run functions (which are Cloud Run services)

Cloud Run jobs and worker pools are not collected.

## How it fits in CCF

The CCF agent starts this binary through HashiCorp go-plugin, passes configuration and policy
paths over gRPC, and receives generated evidence through the runner callback. This repository
does not call the CCF API directly.

During plugin initialisation, the `gcp-cloudrun-service` subject template and any risk templates
declared by the configured policy bundles are registered through the agent API helper.

## Default policy bundle mapping

| Repository                   | Behavior | Primary input                         |
| ---------------------------- | -------- | ------------------------------------- |
| plugin-gcp-cloudrun-policies | service  | input.service + input.service_context |

Any policy path containing `gcp-cloudrun-policies` is run against every service. Set
`policy_behavior` in the agent config to map other bundles to the `service` behavior.

## Configuration

| Key             | Type                     | Default                        | Description                                                                 |
| --------------- | ------------------------ | ------------------------------ | --------------------------------------------------------------------------- |
| `project_ids`   | comma-separated string   | –                              | GCP project IDs whose Cloud Run services are collected.                     |
| `project_id`    | string                   | –                              | A single project ID, used when `project_ids` is not set.                    |
| `locations`     | comma-separated string   | every Cloud Run location       | Cloud Run regions to collect from, e.g. `europe-west2,us-central1`.         |
| `policy_labels` | JSON object as a string  | `{}`                           | Extra labels added to every piece of evidence. They never override the identity labels. |

When neither project key is set, the plugin falls back to the `GOOGLE_CLOUD_PROJECT` environment
variable. Configure fails if no project can be found.

Without `locations`, the plugin lists each project's Cloud Run locations (about 40 regions) and
lists services in each one. Set `locations` to the regions you use to cut the number of calls.

Credentials come from [Application Default Credentials][adc]: a service account key in
`GOOGLE_APPLICATION_CREDENTIALS`, workload identity, or `gcloud auth application-default login`
for local runs.

Any agent-supplied `policy_data` is passed through to Rego as `data.*` and overrides the bundle's
own `data.json`. Keep every key of the bundle's `data.json` in `policy_data`, so the values in force
are visible in the agent config. A check switched off with `require_<check>: false` is reported as
satisfied, not skipped:

```yaml
plugins:
  gcp_cloudrun:
    source: ghcr.io/compliance-framework/plugin-gcp-cloudrun:latest
    protocol_version: 2
    config:
      project_ids: "my-prod-project,my-shared-project"
      locations: "europe-west2"
      policy_labels: '{"team":"platform"}'
    policies:
      - ghcr.io/compliance-framework/plugin-gcp-cloudrun-policies:latest
    policy_data:
      require_restricted_ingress: true
      allowed_ingress_settings: ["INGRESS_TRAFFIC_INTERNAL_ONLY", "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER", "INGRESS_TRAFFIC_NONE"]
      ingress_exempt_service_label_keys: ["public-endpoint"]
      require_non_public_invoker: true
      public_invoker_exempt_service_label_keys: ["public-endpoint"]
      require_dedicated_service_account: true
      default_service_account_patterns: ["-compute@developer\\.gserviceaccount\\.com$", "@appspot\\.gserviceaccount\\.com$"]
      require_secret_manager_for_secret_env_vars: true
      secret_env_var_name_patterns: ["(?i)(password|passwd|secret|token|api_?key|private_?key|credential)"]
      require_cmek_for_all: false
      cmek_required_service_label_keys: ["confidential", "privacy"]
      require_binary_authorization_for_all: false
      binary_authorization_required_service_label_keys: ["production"]
      require_restricted_vpc_egress: true
      allowed_vpc_egress_settings: ["ALL_TRAFFIC"]
```

## Required permissions

The plugin only reads configuration. Grant its identity `roles/run.viewer` on each project, or a
custom role with:

- `run.locations.list` (not needed when `locations` is set)
- `run.services.list`
- `run.services.getIamPolicy`

It never reads environment variable values, secrets or container images.

## Data collected

For each Cloud Run service in the configured projects and locations, the plugin collects and
normalises:

- service name, project ID, location, full resource name (with the project ID), the name as the
  API returned it, UID, URL, functional type, latest ready revision, create and update times
- service labels
- ingress setting, and whether the IAM invoker check is disabled
- IAM policy bindings, including conditional bindings, with any `allUsers` or
  `allAuthenticatedUsers` members and the roles they hold
- Binary Authorization settings (default policy, named policy, breakglass justification)
- the revision template: service account, CMEK key, VPC access (connector, Direct VPC interfaces,
  egress), and each container's name, image and environment variable **names and sources**
  (literal or Secret Manager). Literal values are never read into the policy input.

The policy input has the service under `input.service` and its context under
`input.service_context`. `input.service_context.current` is a flat summary with Cloud Run's API
defaults already applied, so most policies need only one field:

| Field | Type | Meaning |
| --- | --- | --- |
| `service_name`, `project_id`, `location` | string | Identity |
| `ingress` | string | Effective ingress; unset reads as `INGRESS_TRAFFIC_ALL` |
| `is_public` | bool | A binding grants a role to `allUsers` or `allAuthenticatedUsers` |
| `invoker_iam_disabled` | bool | The IAM invoker check is off |
| `service_account` | string | Revision service account; empty means the project default |
| `service_account_set` | bool | `service_account` is not empty |
| `uses_cmek` | bool | The template sets a CMEK key |
| `binary_authorization_enforced` | bool | `use_default` is true or a policy is named |
| `binary_authorization_breakglass` | bool | A breakglass justification is set |
| `vpc_access_configured` | bool | A connector or Direct VPC interface is set |
| `vpc_egress` | string | Effective egress when VPC access is configured (unset reads as `PRIVATE_RANGES_ONLY`); empty otherwise |
| `plaintext_env_vars` | array of `{container, name}` | Env vars set to a literal value |

Service labels are at `input.service_context.labels`. For example:

```rego
violation contains {"id": "service_public_iam_member"} if {
	input.service_context.current.is_public
}
```

If listing a project's locations or a location's services, or reading a service's IAM policy,
fails, the error is logged and returned, the run is marked as failed, and the other services are
still evaluated, including those listed before a listing failed.

## Evidence labels

Every piece of evidence carries `provider` (`gcp`), `type` (`cloudrun-service`),
`resource_name`, `service_name`, `project_id` and `location`. `resource_name`
(`projects/{project_id}/locations/{location}/services/{service}`) is the subject identity, so a
service keeps one evidence stream per policy across runs.

## Development

```shell
go test ./...   # or: make test
make build      # writes dist/plugin
```

The Makefile needs the `opa` CLI installed. To run the plugin against a local agent checked out
next to this repo, see `make run`.

## Releasing

- Releases come from release-please PRs: merging one tags `vX.Y.Z` and publishes the plugin.
- Release candidates (`vX.Y.Z-rcN`) come from the `cut-prerelease` workflow.

## Related repositories

- [plugin-gcp-cloudrun-policies](https://github.com/compliance-framework/plugin-gcp-cloudrun-policies),
  the Rego policies this plugin evaluates
- [plugin-gcp-storage](https://github.com/compliance-framework/plugin-gcp-storage), the plugin
  this one is modelled on
- [local-dev](https://github.com/compliance-framework/local-dev), where the demo agent for this
  plugin runs

[adc]: https://cloud.google.com/docs/authentication/application-default-credentials
