package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/agent/runner"
	"github.com/compliance-framework/agent/runner/proto"
	"github.com/compliance-framework/plugin-gcp-cloudrun/internal"
	"github.com/hashicorp/go-hclog"
	run "google.golang.org/api/run/v2"
	"google.golang.org/protobuf/types/known/structpb"
)

// TestConfigureStoresPolicyData checks that Configure keeps the policy_data
// sent by the agent, and that a later Configure without it clears it.
func TestConfigureStoresPolicyData(t *testing.T) {
	policyData, err := structpb.NewStruct(map[string]interface{}{"approved_values": []interface{}{"data_value"}})
	if err != nil {
		t.Fatalf("build policy data: %v", err)
	}
	plugin := &CompliancePlugin{logger: hclog.NewNullLogger()}
	config := map[string]string{"project_id": "project-a"}

	if _, err := plugin.Configure(&proto.ConfigureRequest{Config: config, PolicyData: policyData}); err != nil {
		t.Fatalf("configure: %v", err)
	}
	values, ok := plugin.policyData["approved_values"].([]interface{})
	if !ok || len(values) != 1 || values[0] != "data_value" {
		t.Fatalf("unexpected policy data: %#v", plugin.policyData)
	}

	if _, err := plugin.Configure(&proto.ConfigureRequest{Config: config}); err != nil {
		t.Fatalf("reconfigure: %v", err)
	}
	if plugin.policyData != nil {
		t.Fatalf("expected policy data to be cleared, got %#v", plugin.policyData)
	}
}

// TestConfigureFailsWithoutAProject checks that a misconfigured agent fails at
// startup instead of collecting nothing.
func TestConfigureFailsWithoutAProject(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_PROJECT", "")

	plugin := &CompliancePlugin{logger: hclog.NewNullLogger()}
	if _, err := plugin.Configure(&proto.ConfigureRequest{}); err == nil {
		t.Fatal("Configure() error = nil, want an error when no project is configured")
	}
}

// TestServicePolicyPaths checks which bundles run against services: by default
// the published bundle and a local checkout of it, but no other plugin's, plus
// any the agent config maps to the service behavior.
func TestServicePolicyPaths(t *testing.T) {
	got := servicePolicyPaths(&proto.EvalRequest{
		PolicyPaths: []string{
			"ghcr.io/compliance-framework/plugin-gcp-cloudrun-policies:v0.1.0",
			"/home/me/plugin-gcp-cloudrun-policies/dist/bundle.tar.gz",
			"ghcr.io/compliance-framework/plugin-gcp-storage-policies:v0.1.0",
			"/policies/custom",
		},
		PolicyBehavior: map[string]*proto.StringList{"custom": {Values: []string{"service"}}},
	})
	want := []string{
		"ghcr.io/compliance-framework/plugin-gcp-cloudrun-policies:v0.1.0",
		"/home/me/plugin-gcp-cloudrun-policies/dist/bundle.tar.gz",
		"/policies/custom",
	}
	if !slices.Equal(got, want) {
		t.Errorf("servicePolicyPaths() = %v, want %v", got, want)
	}
}

// stubCloudRunAPI has the named services in one location, europe-west1.
type stubCloudRunAPI struct {
	names []string
	// iamErrors makes reading the IAM policy of the named service fail.
	iamErrors map[string]error
	// hangLocations makes every location after the first hang until the
	// context ends.
	hangLocations bool
}

func (s stubCloudRunAPI) ListLocations(context.Context, string) ([]string, error) {
	if s.hangLocations {
		return []string{"europe-west1", "stuck-1"}, nil
	}
	return []string{"europe-west1"}, nil
}

func (s stubCloudRunAPI) ListServices(ctx context.Context, projectID, location string) ([]*run.GoogleCloudRunV2Service, error) {
	if location != "europe-west1" {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	services := make([]*run.GoogleCloudRunV2Service, 0, len(s.names))
	for _, name := range s.names {
		services = append(services, &run.GoogleCloudRunV2Service{Name: "projects/" + projectID + "/locations/" + location + "/services/" + name})
	}
	return services, nil
}

func (s stubCloudRunAPI) ServiceIAMBindings(_ context.Context, resourceName string) ([]internal.IAMBinding, error) {
	return nil, s.iamErrors[filepath.Base(resourceName)]
}

// recordingAPIHelper keeps what it is sent, or fails evidence with err if set.
// The embedded interface is nil: other calls would panic.
type recordingAPIHelper struct {
	runner.ApiHelper
	evidences []*proto.Evidence
	templates []*proto.SubjectTemplate
	err       error
}

func (r *recordingAPIHelper) CreateEvidence(_ context.Context, evidences []*proto.Evidence) error {
	if r.err != nil {
		return r.err
	}
	r.evidences = append(r.evidences, evidences...)
	return nil
}

func (r *recordingAPIHelper) UpsertSubjectTemplates(_ context.Context, templates []*proto.SubjectTemplate) error {
	r.templates = append(r.templates, templates...)
	return nil
}

// writePolicyBundle writes one policy to a directory whose path matches the
// default service behavior, and returns that path.
func writePolicyBundle(t *testing.T, policy string) string {
	t.Helper()
	bundle := filepath.Join(t.TempDir(), "gcp-cloudrun-policies")
	if err := os.Mkdir(bundle, 0o750); err != nil {
		t.Fatalf("create bundle: %v", err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "policy.rego"), []byte(policy), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	return bundle
}

func newTestPlugin(api internal.CloudRunAPI) *CompliancePlugin {
	return &CompliancePlugin{
		logger: hclog.NewNullLogger(),
		config: &internal.PluginConfig{ProjectIDs: []string{"project-a"}},
		newCloudRunAPI: func(context.Context) (internal.CloudRunAPI, error) {
			return api, nil
		},
	}
}

// blockedNamesPolicy fails services whose name is in policy_data's
// blocked_names.
const blockedNamesPolicy = `package compliance_framework.blocked_names

import rego.v1

title := "Service name is allowed"

description := "Service names must not be blocked."

violation contains {"id": "service_name_blocked"} if {
	input.service.name in data.blocked_names
}
`

// TestInitRegistersSubjectTemplates checks that Init sends the plugin's subject
// templates to the API.
func TestInitRegistersSubjectTemplates(t *testing.T) {
	apiHelper := &recordingAPIHelper{}
	plugin := &CompliancePlugin{logger: hclog.NewNullLogger()}
	if _, err := plugin.Init(&proto.InitRequest{}, apiHelper); err != nil {
		t.Fatalf("Init() error = %v", err)
	}
	if len(apiHelper.templates) != 1 || apiHelper.templates[0].GetName() != "gcp-cloudrun-service" {
		t.Errorf("registered %v, want the service template", apiHelper.templates)
	}
}

// TestEvalSendsEvidenceForEachService runs a real policy over two services and
// checks the evidence sent for each: the result, which depends on policy_data
// reaching the policy, the title, the labels and the subjects.
func TestEvalSendsEvidenceForEachService(t *testing.T) {
	plugin := newTestPlugin(stubCloudRunAPI{names: []string{"allowed", "blocked"}})
	plugin.config.PolicyLabels = map[string]string{"team": "platform"}
	plugin.policyData = map[string]interface{}{"blocked_names": []interface{}{"blocked"}}
	apiHelper := &recordingAPIHelper{}

	resp, err := plugin.Eval(&proto.EvalRequest{PolicyPaths: []string{writePolicyBundle(t, blockedNamesPolicy)}}, apiHelper)
	if err != nil {
		t.Fatalf("Eval() error = %v", err)
	}
	// A violation is a result, not a failed run.
	if resp.GetStatus() != proto.ExecutionStatus_SUCCESS {
		t.Errorf("Eval() status = %v, want SUCCESS", resp.GetStatus())
	}

	want := []struct {
		service string
		state   proto.EvidenceStatusState
	}{
		{"allowed", proto.EvidenceStatusState_EVIDENCE_STATUS_STATE_SATISFIED},
		{"blocked", proto.EvidenceStatusState_EVIDENCE_STATUS_STATE_NOT_SATISFIED},
	}
	if len(apiHelper.evidences) != len(want) {
		t.Fatalf("sent %d pieces of evidence, want %d", len(apiHelper.evidences), len(want))
	}
	for i, w := range want {
		evidence := apiHelper.evidences[i]
		if got := evidence.GetStatus().GetState(); got != w.state {
			t.Errorf("service %s: state = %v, want %v", w.service, got, w.state)
		}
		if got, wantTitle := evidence.GetTitle(), w.service+" | Service name is allowed"; got != wantTitle {
			t.Errorf("title = %q, want %q", got, wantTitle)
		}
		for key, value := range map[string]string{
			"provider":      "gcp",
			"type":          "cloudrun-service",
			"resource_name": "projects/project-a/locations/europe-west1/services/" + w.service,
			"service_name":  w.service,
			"project_id":    "project-a",
			"location":      "europe-west1",
			"team":          "platform",
		} {
			if got := evidence.GetLabels()[key]; got != value {
				t.Errorf("service %s: label %s = %q, want %q", w.service, key, got, value)
			}
		}
		subjects := make([]string, 0, 2)
		for _, subject := range evidence.GetSubjects() {
			subjects = append(subjects, subject.GetIdentifier())
		}
		if wantSubjects := []string{"common-components/google-cloud-run", "gcp-cloudrun/project-a/europe-west1/" + w.service}; !slices.Equal(subjects, wantSubjects) {
			t.Errorf("service %s: subjects = %v, want %v", w.service, subjects, wantSubjects)
		}
	}
}

// TestEvalFailsWhenEvidenceCannotBeSent checks that a CCF API error stops the
// run with a FAILURE status, names the service, and doesn't hide an error from
// earlier in the run (here, an unreadable IAM policy).
func TestEvalFailsWhenEvidenceCannotBeSent(t *testing.T) {
	sendErr := errors.New("api unavailable")
	iamErr := errors.New("permission denied")
	plugin := newTestPlugin(stubCloudRunAPI{
		names:     []string{"unreadable", "example", "never-sent"},
		iamErrors: map[string]error{"unreadable": iamErr},
	})

	resp, err := plugin.Eval(
		&proto.EvalRequest{PolicyPaths: []string{writePolicyBundle(t, blockedNamesPolicy)}},
		&recordingAPIHelper{err: sendErr},
	)
	if resp.GetStatus() != proto.ExecutionStatus_FAILURE {
		t.Errorf("Eval() status = %v, want FAILURE", resp.GetStatus())
	}
	if !errors.Is(err, sendErr) || !strings.Contains(err.Error(), "send evidence for service projects/project-a/locations/europe-west1/services/example") {
		t.Errorf("Eval() error = %v, want %q for service example", err, sendErr)
	}
	if !errors.Is(err, iamErr) {
		t.Errorf("Eval() error = %v, want it to include the earlier %q", err, iamErr)
	}
	if err != nil && strings.Contains(err.Error(), "never-sent") {
		t.Errorf("Eval() error = %v, want the run to stop at the first send failure", err)
	}
}

// TestEvalKeepsGoingWhenAPolicyFails checks that a bundle that can't be
// evaluated (invalid Rego) gives FAILURE and an error naming the service, while
// evidence from the other bundle is still sent.
func TestEvalKeepsGoingWhenAPolicyFails(t *testing.T) {
	apiHelper := &recordingAPIHelper{}
	plugin := newTestPlugin(stubCloudRunAPI{names: []string{"example"}})

	resp, err := plugin.Eval(&proto.EvalRequest{PolicyPaths: []string{
		writePolicyBundle(t, "not valid rego {"),
		writePolicyBundle(t, blockedNamesPolicy),
	}}, apiHelper)
	if err == nil || !strings.Contains(err.Error(), "services/example") {
		t.Errorf("Eval() error = %v, want the policy error for service example", err)
	}
	if resp.GetStatus() != proto.ExecutionStatus_FAILURE {
		t.Errorf("Eval() status = %v, want FAILURE", resp.GetStatus())
	}
	if len(apiHelper.evidences) != 1 {
		t.Errorf("sent %d pieces of evidence, want 1 from the valid bundle", len(apiHelper.evidences))
	}
}

// TestEvalSendsEvidenceWhenCollectionRunsOutOfTime checks that when collection
// uses up its time, the services read before that are still evaluated and the
// run is marked as failed.
func TestEvalSendsEvidenceWhenCollectionRunsOutOfTime(t *testing.T) {
	apiHelper := &recordingAPIHelper{}
	plugin := newTestPlugin(stubCloudRunAPI{names: []string{"example"}, hangLocations: true})
	plugin.collectTimeout = 50 * time.Millisecond

	resp, err := plugin.Eval(&proto.EvalRequest{PolicyPaths: []string{writePolicyBundle(t, blockedNamesPolicy)}}, apiHelper)
	if !errors.Is(err, context.DeadlineExceeded) || resp.GetStatus() != proto.ExecutionStatus_FAILURE {
		t.Errorf("Eval() = %v, %v; want FAILURE with a timeout", resp, err)
	}
	if len(apiHelper.evidences) != 1 {
		t.Errorf("sent %d pieces of evidence, want 1", len(apiHelper.evidences))
	}
}

// TestEvalSkipsCollectionWhenNoPolicyMatches checks that when no requested
// bundle applies to services, Eval succeeds without creating a client.
func TestEvalSkipsCollectionWhenNoPolicyMatches(t *testing.T) {
	plugin := newTestPlugin(nil)
	plugin.newCloudRunAPI = func(context.Context) (internal.CloudRunAPI, error) {
		t.Error("Cloud Run client created although no service policy was requested")
		return nil, errors.New("unexpected")
	}

	resp, err := plugin.Eval(&proto.EvalRequest{PolicyPaths: []string{"/policies/unrelated-bundle.tar.gz"}}, nil)
	if err != nil || resp.GetStatus() != proto.ExecutionStatus_SUCCESS {
		t.Errorf("Eval() = %v, %v; want SUCCESS", resp, err)
	}
}

// TestEvalFailsBeforeCollecting checks the cases that must give FAILURE with an
// error rather than panic: a nil request, a plugin that was never configured,
// and a client that can't be created (e.g. no credentials).
func TestEvalFailsBeforeCollecting(t *testing.T) {
	noClient := newTestPlugin(nil)
	noClient.newCloudRunAPI = func(context.Context) (internal.CloudRunAPI, error) {
		return nil, errors.New("no credentials")
	}

	for name, test := range map[string]struct {
		plugin  *CompliancePlugin
		request *proto.EvalRequest
	}{
		"nil request":    {newTestPlugin(nil), nil},
		"not configured": {&CompliancePlugin{logger: hclog.NewNullLogger()}, &proto.EvalRequest{}},
		"no client":      {noClient, &proto.EvalRequest{PolicyPaths: []string{"gcp-cloudrun-policies"}}},
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := test.plugin.Eval(test.request, nil)
			if err == nil || resp.GetStatus() != proto.ExecutionStatus_FAILURE {
				t.Errorf("Eval() = %v, %v; want FAILURE with an error", resp, err)
			}
		})
	}
}

// TestEvalContextHasATimeout checks that a run has a deadline, and that
// collection must end before it so there is time left to evaluate.
func TestEvalContextHasATimeout(t *testing.T) {
	ctx, cancel := newEvalContext()
	defer cancel()

	deadline, ok := ctx.Deadline()
	if remaining := time.Until(deadline); !ok || remaining <= 0 || remaining > defaultEvalTimeout {
		t.Errorf("deadline in %s, want within %s", remaining, defaultEvalTimeout)
	}
	if defaultCollectTimeout >= defaultEvalTimeout {
		t.Errorf("collection may take %s of the run's %s", defaultCollectTimeout, defaultEvalTimeout)
	}
}

// TestSubjectTemplates checks that every label a template uses, in its text or
// as identity, is declared in its schema and set on evidence, and that it
// selects on both provider and type.
func TestSubjectTemplates(t *testing.T) {
	evidenceLabels := internal.BuildServiceEvidenceContext(internal.ServiceResource{}, nil).Labels
	templatedLabel := regexp.MustCompile(`{{\s*\.(\w+)\s*}}`)

	for _, template := range buildSubjectTemplates() {
		declared := make(map[string]bool)
		for _, schema := range template.GetLabelSchema() {
			declared[schema.GetKey()] = true
		}

		used := slices.Clone(template.GetIdentityLabelKeys())
		text := template.GetTitleTemplate() + template.GetDescriptionTemplate() + template.GetPurposeTemplate()
		for _, match := range templatedLabel.FindAllStringSubmatch(text, -1) {
			used = append(used, match[1])
		}
		if len(used) == len(template.GetIdentityLabelKeys()) {
			t.Errorf("template %s: found no templated labels", template.GetName())
		}
		for _, key := range used {
			if !declared[key] {
				t.Errorf("template %s: label %q is not in the label schema", template.GetName(), key)
			}
			if _, ok := evidenceLabels[key]; !ok {
				t.Errorf("template %s: label %q is not set on evidence", template.GetName(), key)
			}
		}

		selectors := make(map[string]string)
		for _, selector := range template.GetSelectorLabels() {
			selectors[selector.GetKey()] = selector.GetValue()
		}
		if selectors["provider"] != evidenceLabels["provider"] || selectors["type"] != evidenceLabels["type"] {
			t.Errorf("template %s: selectors = %v, want the evidence's provider and type", template.GetName(), selectors)
		}
	}
}
