package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"cloud.google.com/go/run/apiv2/runpb"
	"github.com/compliance-framework/agent/runner/proto"
	"github.com/compliance-framework/plugin-gcp-cloudrun/internal"
	"github.com/hashicorp/go-hclog"
	"google.golang.org/protobuf/types/known/structpb"
)

// TestConfigureStoresPolicyData checks that Configure keeps the policy_data
// sent by the agent so it can be passed to the Rego policies at Eval time, and
// that a later Configure without policy_data clears it rather than leaving the
// previous run's values behind.
func TestConfigureStoresPolicyData(t *testing.T) {
	policyData, err := structpb.NewStruct(map[string]interface{}{
		"approved_values": []interface{}{"data_value"},
	})
	if err != nil {
		t.Fatalf("build policy data: %v", err)
	}

	plugin := &CompliancePlugin{logger: hclog.NewNullLogger()}
	// A project is required, otherwise Configure fails before it reaches the
	// policy data.
	config := map[string]string{"project_id": "project-a"}

	// First Configure: the policy data should be stored as a plain Go map.
	if _, err := plugin.Configure(&proto.ConfigureRequest{Config: config, PolicyData: policyData}); err != nil {
		t.Fatalf("configure: %v", err)
	}
	values, ok := plugin.policyData["approved_values"].([]interface{})
	if !ok || len(values) != 1 || values[0] != "data_value" {
		t.Fatalf("unexpected policy data: %#v", plugin.policyData)
	}

	// Second Configure with no policy data: the stored data must be reset.
	if _, err := plugin.Configure(&proto.ConfigureRequest{Config: config}); err != nil {
		t.Fatalf("reconfigure: %v", err)
	}
	if plugin.policyData != nil {
		t.Fatalf("expected policy data to be cleared, got %#v", plugin.policyData)
	}
}

// TestConfigureFailsWithoutAProject checks that Configure returns an error when
// no GCP project is set in the config or in GOOGLE_CLOUD_PROJECT, so a
// misconfigured agent fails at startup instead of silently collecting nothing.
func TestConfigureFailsWithoutAProject(t *testing.T) {
	// Blank the env fallback so a project set on the developer's machine
	// can't make this test pass by accident.
	t.Setenv("GOOGLE_CLOUD_PROJECT", "")

	plugin := &CompliancePlugin{logger: hclog.NewNullLogger()}
	if _, err := plugin.Configure(&proto.ConfigureRequest{}); err == nil {
		t.Fatal("Configure() error = nil, want an error when no project is configured")
	}
}

// TestSupportedPolicyBehaviors checks that "service" is the only policy
// behavior the plugin advertises, since Cloud Run services are the only
// resource it collects today.
func TestSupportedPolicyBehaviors(t *testing.T) {
	if got := supportedPolicyBehaviors(); !slices.Equal(got, []string{"service"}) {
		t.Fatalf("supportedPolicyBehaviors() = %v, want [service]", got)
	}
}

// TestDefaultPolicyBehaviorMatchesCloudRunBundles checks the default mapping
// from policy path to behavior. Matching is by substring, so both the
// published OCI bundle and a local checkout of plugin-gcp-cloudrun-policies
// should be run against services, while a bundle for another plugin (here GCS)
// must not be.
func TestDefaultPolicyBehaviorMatchesCloudRunBundles(t *testing.T) {
	request := (&proto.EvalRequest{PolicyPaths: []string{
		"ghcr.io/compliance-framework/plugin-gcp-cloudrun-policies:v0.1.0", // published bundle
		"/home/me/plugin-gcp-cloudrun-policies/dist/bundle.tar.gz",         // local build
		"ghcr.io/compliance-framework/plugin-gcp-storage-policies:v0.1.0",  // another plugin's bundle
	}}).WithDefaultPolicyBehavior(map[string][]string{defaultPolicyBundle: {"service"}})

	got := buildPolicyPathsByBehavior(request)["service"]
	want := []string{
		"ghcr.io/compliance-framework/plugin-gcp-cloudrun-policies:v0.1.0",
		"/home/me/plugin-gcp-cloudrun-policies/dist/bundle.tar.gz",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("service policy paths = %v, want %v", got, want)
	}
}

// TestBuildRequiredDatasetsForServicePolicies checks that having any "service"
// policy path marks the "services" dataset as required, which is what makes
// Eval go and list services.
func TestBuildRequiredDatasetsForServicePolicies(t *testing.T) {
	required := buildRequiredDatasets(map[string][]string{
		"service": {"/tmp/bundle.tar.gz"},
	})
	if !required["services"] {
		t.Fatalf("buildRequiredDatasets() = %v, want services dataset to be required", required)
	}
}

// TestEvalSkipsCollectionWhenNoServicePoliciesMatch checks that when none of
// the requested policy paths apply to services, Eval returns SUCCESS without
// creating a Cloud Run client, so no GCP API calls are made for nothing.
func TestEvalSkipsCollectionWhenNoServicePoliciesMatch(t *testing.T) {
	plugin := &CompliancePlugin{
		logger: hclog.NewNullLogger(),
		config: &internal.PluginConfig{ProjectIDs: []string{"project-a"}},
		// Fails the test if Eval ever tries to build a client.
		newServiceAPI: func(context.Context) (internal.ServiceAPI, func() error, error) {
			t.Fatal("Cloud Run client created although no service policy was requested")
			return nil, nil, nil
		},
	}

	// The path doesn't contain "gcp-cloudrun-policies", so no behavior matches.
	resp, err := plugin.Eval(&proto.EvalRequest{PolicyPaths: []string{"/policies/unrelated-bundle.tar.gz"}}, nil)
	if err != nil {
		t.Fatalf("Eval() error = %v", err)
	}
	if resp.GetStatus() != proto.ExecutionStatus_SUCCESS {
		t.Fatalf("Eval() status = %v, want SUCCESS", resp.GetStatus())
	}
}

// stubServiceAPI returns one private service in one location for every project.
type stubServiceAPI struct{}

func (stubServiceAPI) ListLocations(context.Context, string) ([]string, error) {
	return []string{"europe-west2"}, nil
}

func (stubServiceAPI) ListServices(_ context.Context, projectID string, location string) ([]*runpb.Service, error) {
	return []*runpb.Service{{Name: "projects/" + projectID + "/locations/" + location + "/services/example"}}, nil
}

func (stubServiceAPI) ServiceIAMBindings(context.Context, string) ([]internal.IAMBinding, error) {
	return nil, nil
}

// TestEvalReportsFailureWhenPolicyEvaluationFails checks that a bundle that
// can't be evaluated (here, invalid Rego) gives a FAILURE status to match the
// returned error, even though the services were collected successfully.
func TestEvalReportsFailureWhenPolicyEvaluationFails(t *testing.T) {
	bundle := filepath.Join(t.TempDir(), "gcp-cloudrun-policies")
	if err := os.Mkdir(bundle, 0o750); err != nil {
		t.Fatalf("create bundle: %v", err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "broken.rego"), []byte("not valid rego {"), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	plugin := &CompliancePlugin{
		logger: hclog.NewNullLogger(),
		config: &internal.PluginConfig{ProjectIDs: []string{"project-a"}},
		newServiceAPI: func(context.Context) (internal.ServiceAPI, func() error, error) {
			return stubServiceAPI{}, nil, nil
		},
	}

	resp, err := plugin.Eval(&proto.EvalRequest{PolicyPaths: []string{bundle}}, nil)
	if err == nil {
		t.Fatal("Eval() error = nil, want the policy evaluation error")
	}
	if resp.GetStatus() != proto.ExecutionStatus_FAILURE {
		t.Fatalf("Eval() status = %v, want FAILURE", resp.GetStatus())
	}
}

// TestEvalFailsWhenNotConfigured checks that calling Eval before Configure
// returns FAILURE with an error rather than panicking on the nil config.
func TestEvalFailsWhenNotConfigured(t *testing.T) {
	plugin := &CompliancePlugin{logger: hclog.NewNullLogger()}

	resp, err := plugin.Eval(&proto.EvalRequest{}, nil)
	if err == nil || resp.GetStatus() != proto.ExecutionStatus_FAILURE {
		t.Fatalf("Eval() = %v, %v; want FAILURE with an error", resp, err)
	}
}

// TestSubjectTemplateLabelsAreDeclared checks that every label a subject
// template relies on is declared in its label schema: both the identity labels
// used to key the subject and the labels used in the title template. An
// undeclared label would leave subjects unmatched or titles unrendered.
func TestSubjectTemplateLabelsAreDeclared(t *testing.T) {
	for _, template := range buildSubjectTemplates() {
		declared := make(map[string]bool)
		for _, schema := range template.GetLabelSchema() {
			declared[schema.GetKey()] = true
		}
		// Labels that make up the subject's identity.
		for _, key := range template.GetIdentityLabelKeys() {
			if !declared[key] {
				t.Errorf("template %s: identity label %q is not in the label schema", template.GetName(), key)
			}
		}
		// Labels referenced by the title template ({{ .service_name }} etc.).
		for _, key := range []string{"service_name", "project_id", "location"} {
			if !declared[key] {
				t.Errorf("template %s: templated label %q is not in the label schema", template.GetName(), key)
			}
		}
	}
}

// TestNewEvalContextHasDefaultTimeout checks that the context used for an
// Eval run has a deadline no further away than defaultEvalTimeout, so a hung
// GCP call can't block the agent forever.
func TestNewEvalContextHasDefaultTimeout(t *testing.T) {
	ctx, cancel := newEvalContext()
	defer cancel()

	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("newEvalContext() deadline missing")
	}

	remaining := time.Until(deadline)
	if remaining <= 0 || remaining > defaultEvalTimeout {
		t.Fatalf("newEvalContext() deadline remaining = %s, want within %s", remaining, defaultEvalTimeout)
	}
}
