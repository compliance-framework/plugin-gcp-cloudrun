# GCP Cloud Run CCF Plugin

This plugin collects read-only Google Cloud Run service configuration, evaluates CCF Rego policy
bundles against it, and sends the resulting evidence back through the CCF agent.

## Supported resources

- Cloud Run services, including Cloud Run functions (which are deployed as services)

Cloud Run jobs, worker pools and individual revisions are not covered. Checks read the service's
template, which is what every new revision gets; an older revision that still serves traffic can
differ.

## How it fits in CCF

The CCF agent starts this binary through HashiCorp go-plugin, passes configuration and policy
paths over gRPC, and receives the evidence through the runner callback. This repository does not
call the CCF API directly.

During initialisation the plugin registers the `gcp-cloudrun-service` subject template and any
risk templates declared by the configured policy bundles.

## Default policy bundle mapping

| Repository                   | Behavior  | Primary input                             |
| ---------------------------- | --------- | ----------------------------------------- |
| plugin-gcp-cloudrun-policies | `service` | `input.service` + `input.service_context` |

Any policy path containing `gcp-cloudrun-policies` is run against every service. Set
`policy_behavior` in the agent config to map other bundles to the `service` behavior. If no
configured bundle maps to it, nothing is collected.

## Configuration

| Key             | Type                 | Default                | Description                                                                           |
| --------------- | -------------------- | ---------------------- | ------------------------------------------------------------------------------------- |
| `project_ids`   | comma-separated list | none                   | GCP project IDs whose services are collected.                                         |
| `project_id`    | string               | `GOOGLE_CLOUD_PROJECT` | A single project ID, used when `project_ids` is not set. Several values are an error. |
| `locations`     | comma-separated list | every location         | Collect only from these locations, e.g. `europe-west1,us-central1`.                   |
| `policy_labels` | JSON object          | none                   | Extra labels added to every piece of evidence. They never override identity labels.   |

When neither project key is set, the plugin uses the `GOOGLE_CLOUD_PROJECT` environment variable.
Configure fails if no project can be found.

Write each project the same way every time: evidence is identified by the project as configured,
so switching between a project's ID and its number starts new evidence streams.

`policy_data` from the agent config reaches the policies as `data.<key>` and overrides the
bundle's own defaults. This example repeats those defaults, so that the values in force are
visible in the config:

```yaml
plugins:
  gcp_cloudrun:
    source: ghcr.io/compliance-framework/plugin-gcp-cloudrun:latest
    protocol_version: 2
    config:
      project_ids: "my-prod-project,my-shared-project"
      policy_labels: '{"team":"platform"}'
    policies:
      - ghcr.io/compliance-framework/plugin-gcp-cloudrun-policies:latest
    policy_data:
      require_restricted_ingress: true
      allowed_ingress_settings:
        - INGRESS_TRAFFIC_INTERNAL_ONLY
        - INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER
        - INGRESS_TRAFFIC_NONE
      ingress_exempt_service_label_keys: [public-endpoint]
      require_non_public_invoker: true
      public_invoker_exempt_service_label_keys: [public-endpoint]
      require_dedicated_service_account: true
      default_service_account_patterns:
        - '-compute@developer\.gserviceaccount\.com$'
        - '@appspot\.gserviceaccount\.com$'
      require_secret_manager_for_secret_env_vars: true
      secret_env_var_name_patterns:
        - '(?i)(password|passwd|secret|token|api_?key|private_?key|credential)'
      require_cmek_for_all: false
      cmek_required_service_label_keys: [confidential, privacy]
      require_binary_authorization_for_all: false
      binary_authorization_required_service_label_keys: [production]
      require_restricted_vpc_egress: true
      allowed_vpc_egress_settings: [ALL_TRAFFIC]
```

## Credentials

Credentials come from [Application Default Credentials][adc]: a service account key in
`GOOGLE_APPLICATION_CREDENTIALS`, workload identity, or `gcloud auth application-default login`
for local runs.

## Required permissions

The plugin only reads configuration. Grant its identity `roles/run.viewer` on each project, or a
custom role with:

- `run.services.list`
- `run.services.getIamPolicy`
- `run.locations.list`, only if `locations` is not set

The Cloud Run Admin API (`run.googleapis.com`) must be enabled in each project.

## Data collected

The agent uploads the policy input with the evidence, so the plugin copies only the fields below
and never the raw API resource.

`input.service` identifies the service: `name`, `project_id`, `location`, `resource_name`, `uid`
and `functional_type`.

`input.service_context.labels` holds the service's own GCP labels.

`input.service_context.current` is a flat summary. Every key is always present:

| Field                                                      | Value                                                                                                      |
| ---------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `resource_name`, `service_name`, `project_id`, `location`  | The service's identity, repeated                                                                           |
| `ingress`                                                  | Ingress setting, `""` if unset                                                                             |
| `invoker_iam_disabled`                                     | Whether the IAM check on callers is turned off                                                             |
| `iam_bindings`                                             | `role`, `members` and, for conditional bindings, the `condition` expression                                |
| `service_account`                                          | Service account the service runs as, `""` if unset                                                         |
| `encryption_key`                                           | Customer-managed encryption key, `""` if unset                                                             |
| `binary_authorization_use_default`                         | Whether the project's default Binary Authorization policy applies                                          |
| `binary_authorization_policy`                              | A specific Binary Authorization policy, `""` if unset                                                      |
| `binary_authorization_breakglass_used`                     | Whether a breakglass justification is set (not its text)                                                   |
| `vpc_access_configured`                                    | Whether the service has a VPC connector or Direct VPC network interfaces                                   |
| `vpc_egress`                                               | VPC egress setting, `""` if unset                                                                          |
| `env_vars`                                                 | `container`, `name`, `has_literal_value` and `has_secret_ref` per environment variable. **Never its value.** |

Unset settings are passed on as they are; the policies apply the API's defaults. `iam_bindings`
covers the policy set on the service itself, not roles inherited from its project, folder or
organization.

For example, a policy can read:

```rego
violation contains {"id": "invoker_iam_disabled"} if {
	input.service_context.current.invoker_iam_disabled
}
```

### Evidence labels

Every piece of evidence has these labels, plus any `policy_labels`:

| Label                                    | Value                                                                               |
| ---------------------------------------- | ----------------------------------------------------------------------------------- |
| `provider`                               | `gcp`                                                                               |
| `type`                                   | `cloudrun-service`                                                                  |
| `resource_name`                          | `projects/{project}/locations/{location}/services/{service}`, the stable identifier |
| `service_name`, `project_id`, `location` | The parts of `resource_name`                                                        |

## Error behaviour

If part of the configuration can't be read or a policy can't be evaluated, the error is logged and
returned and the run is marked as failed, but everything else is still evaluated and its evidence
sent. This covers a project, location or later page that can't be listed, a listing the API
reports as incomplete, and a policy that errors. A service whose IAM policy can't be read gets no
evidence in that run, because it would otherwise look private.

Failing to send evidence stops the run.

Calls are tried up to 5 times on temporary errors (408, 429, 5xx and connection failures), for at
most 30 seconds per project when listing locations, 1 minute per location when listing services,
and 30 seconds per IAM policy. A run lasts at most 10 minutes, of which collection may use 8.
Locations are read one after another, so setting `locations` makes runs shorter.

## Development

The Makefile needs the [`opa`](https://www.openpolicyagent.org/docs/latest/cli/) CLI.

```shell
make test       # or: go test ./...
make build      # writes dist/plugin
```

To run the plugin against a local agent checked out next to this repo, see `make run`.

## Releasing

- Releases come from release-please PRs: merging one tags `vX.Y.Z` and publishes the plugin.
- Release candidates (`vX.Y.Z-rcN`) come from the `cut-prerelease` workflow.

## Related repositories

- [plugin-gcp-cloudrun-policies](https://github.com/compliance-framework/plugin-gcp-cloudrun-policies),
  the Rego policies this plugin evaluates
- [plugin-gcp-storage](https://github.com/compliance-framework/plugin-gcp-storage), the equivalent
  for Cloud Storage buckets
- [local-dev](https://github.com/compliance-framework/local-dev), which runs the agent, API and
  plugins end to end

[adc]: https://cloud.google.com/docs/authentication/application-default-credentials
