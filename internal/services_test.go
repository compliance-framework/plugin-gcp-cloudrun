package internal

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/go-hclog"
	run "google.golang.org/api/run/v2"
)

// fakeCloudRunAPI is an in-memory CloudRunAPI. Locations are keyed by project,
// services by "project/location" and bindings by resource name. An entry in
// errs, under the same keys, makes that call fail; what was listed is still
// returned, as when a later page fails.
type fakeCloudRunAPI struct {
	locations map[string][]string
	services  map[string][]*run.GoogleCloudRunV2Service
	bindings  map[string][]IAMBinding
	errs      map[string]error

	locationCalls int
}

func (f *fakeCloudRunAPI) ListLocations(_ context.Context, projectID string) ([]string, error) {
	f.locationCalls++
	return f.locations[projectID], f.errs[projectID]
}

func (f *fakeCloudRunAPI) ListServices(_ context.Context, projectID, location string) ([]*run.GoogleCloudRunV2Service, error) {
	key := projectID + "/" + location
	return f.services[key], f.errs[key]
}

func (f *fakeCloudRunAPI) ServiceIAMBindings(_ context.Context, resourceName string) ([]IAMBinding, error) {
	return f.bindings[resourceName], f.errs[resourceName]
}

// namedServices returns otherwise empty services, named as the API does.
func namedServices(projectID, location string, names ...string) []*run.GoogleCloudRunV2Service {
	services := make([]*run.GoogleCloudRunV2Service, 0, len(names))
	for _, name := range names {
		services = append(services, &run.GoogleCloudRunV2Service{
			Name: "projects/" + projectID + "/locations/" + location + "/services/" + name,
		})
	}
	return services
}

func resourceNames(datasets []ServiceDataset) []string {
	names := make([]string, 0, len(datasets))
	for _, dataset := range datasets {
		names = append(names, dataset.Service.ResourceName)
	}
	return names
}

// TestCollectFromEmptyScope checks that a project with locations but no
// services gives no datasets and no error.
func TestCollectFromEmptyScope(t *testing.T) {
	api := &fakeCloudRunAPI{locations: map[string][]string{"project-a": {"us-central1"}}}

	datasets, err := CollectServiceDatasets(context.Background(), hclog.NewNullLogger(), api, []string{"project-a"}, nil)
	if err != nil || len(datasets) != 0 {
		t.Errorf("CollectServiceDatasets() = %v, %v; want nothing", datasets, err)
	}
}

// TestCollectFailsWhenAProjectHasNoLocations checks that an empty location list
// is an error: no service was looked for, so the run must not look successful.
func TestCollectFailsWhenAProjectHasNoLocations(t *testing.T) {
	_, err := CollectServiceDatasets(context.Background(), hclog.NewNullLogger(), &fakeCloudRunAPI{}, []string{"project-a"}, nil)
	if err == nil || !strings.Contains(err.Error(), "project-a") {
		t.Errorf("CollectServiceDatasets() error = %v, want one naming project-a", err)
	}
}

// TestCollectUsesConfiguredLocations checks that configured locations are the
// only ones listed, without asking the API which locations exist.
func TestCollectUsesConfiguredLocations(t *testing.T) {
	api := &fakeCloudRunAPI{
		locations: map[string][]string{"project-a": {"us-central1", "europe-west1"}},
		services: map[string][]*run.GoogleCloudRunV2Service{
			"project-a/us-central1":  namedServices("project-a", "us-central1", "not-wanted"),
			"project-a/europe-west1": namedServices("project-a", "europe-west1", "wanted"),
		},
	}

	datasets, err := CollectServiceDatasets(context.Background(), hclog.NewNullLogger(), api, []string{"project-a"}, []string{"europe-west1"})
	if err != nil {
		t.Fatalf("CollectServiceDatasets() error = %v", err)
	}
	if got, want := resourceNames(datasets), []string{"projects/project-a/locations/europe-west1/services/wanted"}; !slices.Equal(got, want) {
		t.Errorf("collected %v, want %v", got, want)
	}
	if api.locationCalls != 0 {
		t.Errorf("ListLocations called %d times, want 0", api.locationCalls)
	}
}

// TestCollectContinuesPastErrors checks that every kind of failure is reported
// by name while everything else, including what was listed before a listing
// failed, is still collected.
func TestCollectContinuesPastErrors(t *testing.T) {
	api := &fakeCloudRunAPI{
		locations: map[string][]string{
			"project-a": {"partial", "healthy"},
			"project-b": {"first-page"}, // the location listing fails after this one
			"project-c": {"healthy"},
		},
		services: map[string][]*run.GoogleCloudRunV2Service{
			"project-a/partial": namedServices("project-a", "partial", "before-error"),
			"project-a/healthy": append(namedServices("project-a", "healthy", "unreadable", "readable"),
				nil, &run.GoogleCloudRunV2Service{Name: "malformed"}),
			"project-b/first-page": namedServices("project-b", "first-page", "kept"),
			"project-c/healthy":    namedServices("project-c", "healthy", "last"),
		},
		errs: map[string]error{
			"project-a/partial": errors.New("second page failed"),
			"project-b":         errors.New("locations page failed"),
			"projects/project-a/locations/healthy/services/unreadable": errors.New("iam denied"),
		},
	}

	datasets, err := CollectServiceDatasets(context.Background(), hclog.NewNullLogger(), api, []string{"project-a", "project-b", "project-c"}, nil)

	want := []string{
		"projects/project-a/locations/partial/services/before-error",
		"projects/project-a/locations/healthy/services/readable",
		"projects/project-b/locations/first-page/services/kept",
		"projects/project-c/locations/healthy/services/last",
	}
	if got := resourceNames(datasets); !slices.Equal(got, want) {
		t.Errorf("collected %v, want %v", got, want)
	}
	if err == nil {
		t.Fatal("CollectServiceDatasets() error = nil, want every failure")
	}
	for _, want := range []string{
		"project project-a, location partial: second page failed",
		"project project-b: locations page failed",
		"services/unreadable: iam denied",
		"empty service",
		`"malformed"`,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

// secretMarker stands in for a secret in the policy input tests.
const secretMarker = "s3cr3t-marker"

// fullService has every collected field set, and secretMarker everywhere else a
// secret could sit.
func fullService() *run.GoogleCloudRunV2Service {
	return &run.GoogleCloudRunV2Service{
		// The API may answer with the project number instead of the ID.
		Name:               "projects/123456789/locations/europe-west1/services/checkout",
		Uid:                "uid-1",
		FunctionalType:     "FUNCTIONAL_TYPE_AGENT",
		Labels:             map[string]string{"env": "prod"},
		Annotations:        map[string]string{"note": secretMarker},
		Description:        secretMarker,
		Client:             secretMarker,
		CustomAudiences:    []string{secretMarker},
		Ingress:            "INGRESS_TRAFFIC_INTERNAL_ONLY",
		InvokerIamDisabled: true,
		BinaryAuthorization: &run.GoogleCloudRunV2BinaryAuthorization{
			UseDefault:              true,
			Policy:                  "projects/project-a/platforms/cloudRun/strict",
			BreakglassJustification: secretMarker,
		},
		BuildConfig: &run.GoogleCloudRunV2BuildConfig{EnvironmentVariables: map[string]string{"BUILD_TOKEN": secretMarker}},
		Template: &run.GoogleCloudRunV2RevisionTemplate{
			Annotations:    map[string]string{"note": secretMarker},
			Labels:         map[string]string{"note": secretMarker},
			ServiceAccount: "checkout@project-a.iam.gserviceaccount.com",
			EncryptionKey:  "projects/project-a/locations/europe-west1/keyRings/r/cryptoKeys/k",
			VpcAccess: &run.GoogleCloudRunV2VpcAccess{
				Connector: "projects/project-a/locations/europe-west1/connectors/c",
				Egress:    "ALL_TRAFFIC",
			},
			Containers: []*run.GoogleCloudRunV2Container{
				nil,
				{
					Name:    "app",
					Image:   "example.com/app:" + secretMarker,
					Command: []string{"serve", secretMarker},
					Args:    []string{"--password=" + secretMarker},
					LivenessProbe: &run.GoogleCloudRunV2Probe{HttpGet: &run.GoogleCloudRunV2HTTPGetAction{
						HttpHeaders: []*run.GoogleCloudRunV2HTTPHeader{{Name: "Authorization", Value: secretMarker}},
					}},
					Env: []*run.GoogleCloudRunV2EnvVar{
						nil,
						{Name: "DB_PASSWORD", Value: secretMarker},
						{Name: "API_KEY", ValueSource: &run.GoogleCloudRunV2EnvVarSource{
							SecretKeyRef: &run.GoogleCloudRunV2SecretKeySelector{Secret: secretMarker, Version: "1"},
						}},
						{Name: "EMPTY"},
					},
				},
				{Name: "sidecar", Env: []*run.GoogleCloudRunV2EnvVar{{Name: "MODE", Value: "proxy"}}},
			},
		},
	}
}

// buildInput collects one service in project-a/europe-west1 and returns its
// policy input, both decoded and as the JSON the agent uploads.
func buildInput(t *testing.T, service *run.GoogleCloudRunV2Service, bindings []IAMBinding) (map[string]interface{}, string) {
	t.Helper()
	resource, err := newServiceResource("project-a", "europe-west1", service)
	if err != nil {
		t.Fatalf("newServiceResource() error = %v", err)
	}
	input, err := BuildServicePolicyInput(newServiceDataset(resource, service, bindings))
	if err != nil {
		t.Fatalf("BuildServicePolicyInput() error = %v", err)
	}
	data, err := json.Marshal(input)
	if err != nil {
		t.Fatalf("encode input: %v", err)
	}
	return input, string(data)
}

func assertInput(t *testing.T, got map[string]interface{}, wantJSON string) {
	t.Helper()
	want := make(map[string]interface{})
	if err := json.Unmarshal([]byte(wantJSON), &want); err != nil {
		t.Fatalf("decode expected input: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		gotJSON, _ := json.MarshalIndent(got, "", "  ")
		t.Errorf("input =\n%s\nwant\n%s", gotJSON, wantJSON)
	}
}

// TestPolicyInputForFullService checks the whole input document, the contract
// with plugin-gcp-cloudrun-policies, for a service with every setting on.
func TestPolicyInputForFullService(t *testing.T) {
	input, _ := buildInput(t, fullService(), []IAMBinding{
		{Role: "roles/run.invoker", Members: []string{"allUsers"}},
		{Role: "roles/run.admin", Members: []string{"user:a@example.com"}, Condition: "true"},
	})

	assertInput(t, input, `{
		"service": {
			"name": "checkout",
			"project_id": "project-a",
			"location": "europe-west1",
			"resource_name": "projects/project-a/locations/europe-west1/services/checkout",
			"uid": "uid-1",
			"functional_type": "FUNCTIONAL_TYPE_AGENT"
		},
		"service_context": {
			"labels": {"env": "prod"},
			"current": {
				"resource_name": "projects/project-a/locations/europe-west1/services/checkout",
				"service_name": "checkout",
				"project_id": "project-a",
				"location": "europe-west1",
				"ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY",
				"invoker_iam_disabled": true,
				"iam_bindings": [
					{"role": "roles/run.invoker", "members": ["allUsers"]},
					{"role": "roles/run.admin", "members": ["user:a@example.com"], "condition": "true"}
				],
				"service_account": "checkout@project-a.iam.gserviceaccount.com",
				"encryption_key": "projects/project-a/locations/europe-west1/keyRings/r/cryptoKeys/k",
				"binary_authorization_use_default": true,
				"binary_authorization_policy": "projects/project-a/platforms/cloudRun/strict",
				"binary_authorization_breakglass_used": true,
				"vpc_access_configured": true,
				"vpc_egress": "ALL_TRAFFIC",
				"env_vars": [
					{"container": "app", "name": "DB_PASSWORD", "has_literal_value": true, "has_secret_ref": false},
					{"container": "app", "name": "API_KEY", "has_literal_value": false, "has_secret_ref": true},
					{"container": "app", "name": "EMPTY", "has_literal_value": false, "has_secret_ref": false},
					{"container": "sidecar", "name": "MODE", "has_literal_value": true, "has_secret_ref": false}
				]
			}
		}
	}`)
}

// TestPolicyInputForBareService checks that a service with nothing set, not
// even labels or a template, still has every key, with empty lists and objects
// rather than null.
func TestPolicyInputForBareService(t *testing.T) {
	bare := `{
		"service": {
			"name": "bare",
			"project_id": "project-a",
			"location": "europe-west1",
			"resource_name": "projects/project-a/locations/europe-west1/services/bare",
			"uid": "",
			"functional_type": ""
		},
		"service_context": {
			"labels": {},
			"current": {
				"resource_name": "projects/project-a/locations/europe-west1/services/bare",
				"service_name": "bare",
				"project_id": "project-a",
				"location": "europe-west1",
				"ingress": "",
				"invoker_iam_disabled": false,
				"iam_bindings": [],
				"service_account": "",
				"encryption_key": "",
				"binary_authorization_use_default": false,
				"binary_authorization_policy": "",
				"binary_authorization_breakglass_used": false,
				"vpc_access_configured": false,
				"vpc_egress": "",
				"env_vars": []
			}
		}
	}`

	service := namedServices("project-a", "europe-west1", "bare")[0]
	input, _ := buildInput(t, service, nil)
	assertInput(t, input, bare)

	// Settings that are present but empty give the same result.
	service.BinaryAuthorization = &run.GoogleCloudRunV2BinaryAuthorization{}
	service.Template = &run.GoogleCloudRunV2RevisionTemplate{VpcAccess: &run.GoogleCloudRunV2VpcAccess{}}
	input, _ = buildInput(t, service, []IAMBinding{})
	assertInput(t, input, bare)
}

// TestDirectVPCCountsAsVPCAccess checks that a service attached to a VPC
// through network interfaces, with no connector, is reported as attached.
func TestDirectVPCCountsAsVPCAccess(t *testing.T) {
	service := namedServices("project-a", "europe-west1", "direct")[0]
	service.Template = &run.GoogleCloudRunV2RevisionTemplate{VpcAccess: &run.GoogleCloudRunV2VpcAccess{
		NetworkInterfaces: []*run.GoogleCloudRunV2NetworkInterface{{Network: "default"}},
	}}

	resource, err := newServiceResource("project-a", "europe-west1", service)
	if err != nil {
		t.Fatalf("newServiceResource() error = %v", err)
	}
	if !newServiceDataset(resource, service, nil).Context.Current.VPCAccessConfigured {
		t.Error("VPCAccessConfigured = false, want true for Direct VPC")
	}
}

// TestPolicyInputHoldsNoSecrets checks that nothing from the places a secret
// can sit (env values, arguments, annotations, probe headers and so on)
// reaches the input, which the agent uploads with the evidence.
func TestPolicyInputHoldsNoSecrets(t *testing.T) {
	_, inputJSON := buildInput(t, fullService(), nil)
	if strings.Contains(inputJSON, secretMarker) {
		t.Errorf("policy input contains %q:\n%s", secretMarker, inputJSON)
	}
}

// TestIdentityComesFromConfig checks that a service the API names by project
// number is still identified by the configured project ID, in its resource name
// and labels, so its evidence stream doesn't change.
func TestIdentityComesFromConfig(t *testing.T) {
	api := &fakeCloudRunAPI{services: map[string][]*run.GoogleCloudRunV2Service{
		"project-a/europe-west1": namedServices("123456789", "europe-west1", "checkout"),
	}}

	datasets, err := CollectServiceDatasets(context.Background(), hclog.NewNullLogger(), api, []string{"project-a"}, []string{"europe-west1"})
	if err != nil || len(datasets) != 1 {
		t.Fatalf("CollectServiceDatasets() = %v, %v; want one service", datasets, err)
	}
	labels := BuildServiceEvidenceContext(datasets[0].Service, nil).Labels
	for key, want := range map[string]string{
		"resource_name": "projects/project-a/locations/europe-west1/services/checkout",
		"project_id":    "project-a",
		"service_name":  "checkout",
		"location":      "europe-west1",
	} {
		if labels[key] != want {
			t.Errorf("label %s = %q, want %q", key, labels[key], want)
		}
	}
}
