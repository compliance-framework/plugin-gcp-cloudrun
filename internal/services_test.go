package internal

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"cloud.google.com/go/run/apiv2/runpb"
	"github.com/hashicorp/go-hclog"
)

// fakeServiceAPI is an in-memory stand-in for the Cloud Run API so the
// collector can be tested without GCP credentials. Entries in the error maps
// make the matching project, location or service fail. A location with both
// services and a list error simulates a listing that fails part way.
type fakeServiceAPI struct {
	locationsByProject  map[string][]string
	locationErrors      map[string]error
	servicesByLocation  map[string][]*runpb.Service // key: project/location
	listErrors          map[string]error            // key: project/location
	bindingsByService   map[string][]IAMBinding
	iamErrors           map[string]error
	listLocationsCalled bool
}

func (f *fakeServiceAPI) ListLocations(_ context.Context, projectID string) ([]string, error) {
	f.listLocationsCalled = true
	return f.locationsByProject[projectID], f.locationErrors[projectID]
}

func (f *fakeServiceAPI) ListServices(_ context.Context, projectID string, location string) ([]*runpb.Service, error) {
	key := projectID + "/" + location
	return f.servicesByLocation[key], f.listErrors[key]
}

func (f *fakeServiceAPI) ServiceIAMBindings(_ context.Context, serviceName string) ([]IAMBinding, error) {
	if err := f.iamErrors[serviceName]; err != nil {
		return nil, err
	}
	return f.bindingsByService[serviceName], nil
}

func apiServiceName(project, location, id string) string {
	return "projects/" + project + "/locations/" + location + "/services/" + id
}

// TestServiceDatasetFromAPIForHardenedService checks the mapping from the
// Cloud Run API's Service to the policy input for a service with every
// control in the mapping turned on: internal ingress, no public IAM, a
// dedicated service account, CMEK, Binary Authorization, all-traffic VPC
// egress and secrets from Secret Manager.
func TestServiceDatasetFromAPIForHardenedService(t *testing.T) {
	service := &runpb.Service{
		// The API may return the project number; the resource name label
		// must still use the configured project ID.
		Name:    apiServiceName("123456789", "europe-west2", "billing-api"),
		Uid:     "uid-1",
		Labels:  map[string]string{"confidential": "true"},
		Ingress: runpb.IngressTraffic_INGRESS_TRAFFIC_INTERNAL_ONLY,
		BinaryAuthorization: &runpb.BinaryAuthorization{
			BinauthzMethod: &runpb.BinaryAuthorization_UseDefault{UseDefault: true},
		},
		Template: &runpb.RevisionTemplate{
			ServiceAccount: "billing-api@project-a.iam.gserviceaccount.com",
			EncryptionKey:  "projects/project-a/locations/europe-west2/keyRings/r/cryptoKeys/k",
			VpcAccess: &runpb.VpcAccess{
				Connector: "projects/project-a/locations/europe-west2/connectors/c",
				Egress:    runpb.VpcAccess_ALL_TRAFFIC,
			},
			Containers: []*runpb.Container{{
				Name:  "app",
				Image: "europe-docker.pkg.dev/project-a/app/billing:1.0",
				Env: []*runpb.EnvVar{{
					Name: "DB_PASSWORD",
					Values: &runpb.EnvVar_ValueSource{ValueSource: &runpb.EnvVarSource{
						SecretKeyRef: &runpb.SecretKeySelector{Secret: "db-password", Version: "latest"},
					}},
				}},
			}},
		},
	}
	bindings := []IAMBinding{{Role: "roles/run.invoker", Members: []string{"serviceAccount:frontend@project-a.iam.gserviceaccount.com"}}}

	dataset := ServiceDatasetFromAPI("project-a", "europe-west2", service, bindings)

	if got, want := dataset.Service.ResourceName, "projects/project-a/locations/europe-west2/services/billing-api"; got != want {
		t.Errorf("ResourceName = %q, want %q", got, want)
	}
	if dataset.Service.APIName != service.Name || dataset.Service.Name != "billing-api" {
		t.Errorf("Service = %+v", dataset.Service)
	}

	current := dataset.Context.Current
	if current.Ingress != "INGRESS_TRAFFIC_INTERNAL_ONLY" || current.IsPublic || current.InvokerIAMDisabled {
		t.Errorf("ingress/IAM summary = %+v", current)
	}
	if !current.ServiceAccountSet || current.ServiceAccount != "billing-api@project-a.iam.gserviceaccount.com" {
		t.Errorf("service account summary = %+v", current)
	}
	if !current.UsesCMEK || !current.BinaryAuthorizationEnforced || current.BinaryAuthorizationBreakglass {
		t.Errorf("CMEK/binauthz summary = %+v", current)
	}
	if !current.VPCAccessConfigured || current.VPCEgress != "ALL_TRAFFIC" {
		t.Errorf("VPC summary = %+v", current)
	}
	if len(current.PlaintextEnvVars) != 0 {
		t.Errorf("PlaintextEnvVars = %v, want none: the only var comes from Secret Manager", current.PlaintextEnvVars)
	}
	if env := dataset.Context.Template.Containers[0].Env[0]; env.Source != "secret" || env.Secret != "db-password" || env.SecretVersion != "latest" {
		t.Errorf("env = %+v", env)
	}
}

// TestServiceDatasetFromAPIAppliesAPIDefaults checks that unset settings in
// the API response read as what Cloud Run actually does: unset ingress serves
// all traffic, an unset service account is the project default (so
// service_account_set is false), and an unset egress on a VPC-attached service
// routes only private ranges. With no VPC access, vpc_egress stays empty.
func TestServiceDatasetFromAPIAppliesAPIDefaults(t *testing.T) {
	bare := &runpb.Service{
		Name:     apiServiceName("project-a", "us-central1", "bare"),
		Template: &runpb.RevisionTemplate{Containers: []*runpb.Container{{Image: "gcr.io/x/y"}}},
	}
	current := ServiceDatasetFromAPI("project-a", "us-central1", bare, nil).Context.Current
	if current.Ingress != "INGRESS_TRAFFIC_ALL" {
		t.Errorf("Ingress = %q, want INGRESS_TRAFFIC_ALL", current.Ingress)
	}
	if current.ServiceAccountSet || current.UsesCMEK || current.BinaryAuthorizationEnforced {
		t.Errorf("summary = %+v, want nothing set", current)
	}
	if current.VPCAccessConfigured || current.VPCEgress != "" {
		t.Errorf("VPC summary = %+v, want not configured", current)
	}

	directVPC := &runpb.Service{
		Name: apiServiceName("project-a", "us-central1", "direct-vpc"),
		Template: &runpb.RevisionTemplate{VpcAccess: &runpb.VpcAccess{
			NetworkInterfaces: []*runpb.VpcAccess_NetworkInterface{{Network: "default"}},
		}},
	}
	current = ServiceDatasetFromAPI("project-a", "us-central1", directVPC, nil).Context.Current
	if !current.VPCAccessConfigured || current.VPCEgress != "PRIVATE_RANGES_ONLY" {
		t.Errorf("Direct VPC summary = %+v, want configured with PRIVATE_RANGES_ONLY", current)
	}
}

// TestServiceDatasetFromAPIFlagsExposure checks the summary for a service that
// fails the public-access and secret checks: allUsers and
// allAuthenticatedUsers bindings are reported (sorted, deduplicated), the
// invoker IAM check being off is reported, breakglass is reported, and every
// literal env var is listed by container and name.
func TestServiceDatasetFromAPIFlagsExposure(t *testing.T) {
	service := &runpb.Service{
		Name:               apiServiceName("project-a", "us-central1", "public"),
		Ingress:            runpb.IngressTraffic_INGRESS_TRAFFIC_ALL,
		InvokerIamDisabled: true,
		BinaryAuthorization: &runpb.BinaryAuthorization{
			BinauthzMethod:          &runpb.BinaryAuthorization_UseDefault{UseDefault: true},
			BreakglassJustification: "incident 42",
		},
		Template: &runpb.RevisionTemplate{Containers: []*runpb.Container{
			{Name: "app", Env: []*runpb.EnvVar{
				{Name: "API_TOKEN", Values: &runpb.EnvVar_Value{Value: "s3cr3t"}},
				{Name: "LOG_LEVEL", Values: &runpb.EnvVar_Value{Value: "debug"}},
			}},
		}},
	}
	bindings := []IAMBinding{
		{Role: "roles/run.invoker", Members: []string{"allUsers", "allAuthenticatedUsers"}},
		{Role: "roles/run.viewer", Members: []string{"allUsers"}},
	}

	dataset := ServiceDatasetFromAPI("project-a", "us-central1", service, bindings)
	current := dataset.Context.Current

	if !current.IsPublic || !current.InvokerIAMDisabled || !current.BinaryAuthorizationBreakglass {
		t.Errorf("summary = %+v", current)
	}
	if want := []string{"allAuthenticatedUsers", "allUsers"}; !slices.Equal(dataset.Context.IAM.PublicMembers, want) {
		t.Errorf("PublicMembers = %v, want %v", dataset.Context.IAM.PublicMembers, want)
	}
	if want := []string{"roles/run.invoker", "roles/run.viewer"}; !slices.Equal(dataset.Context.IAM.PublicRoles, want) {
		t.Errorf("PublicRoles = %v, want %v", dataset.Context.IAM.PublicRoles, want)
	}
	want := []EnvVarRef{{Container: "app", Name: "API_TOKEN"}, {Container: "app", Name: "LOG_LEVEL"}}
	if !slices.Equal(current.PlaintextEnvVars, want) {
		t.Errorf("PlaintextEnvVars = %v, want %v", current.PlaintextEnvVars, want)
	}
}

// TestServicePolicyInputNeverContainsEnvValues checks that a literal env var's
// value never reaches the policy input, so a secret can't leak into evidence.
func TestServicePolicyInputNeverContainsEnvValues(t *testing.T) {
	service := &runpb.Service{
		Name: apiServiceName("project-a", "us-central1", "leaky"),
		Template: &runpb.RevisionTemplate{Containers: []*runpb.Container{{
			Env: []*runpb.EnvVar{{Name: "API_TOKEN", Values: &runpb.EnvVar_Value{Value: "do-not-leak-me"}}},
		}}},
	}
	input, err := BuildServicePolicyInput(ServiceDatasetFromAPI("project-a", "us-central1", service, nil))
	if err != nil {
		t.Fatalf("BuildServicePolicyInput() error = %v", err)
	}
	encoded, err := json.Marshal(input)
	if err != nil {
		t.Fatalf("marshal input: %v", err)
	}
	if strings.Contains(string(encoded), "do-not-leak-me") {
		t.Fatalf("policy input contains an env var value: %s", encoded)
	}
	if !strings.Contains(string(encoded), `"service_context"`) || !strings.Contains(string(encoded), `"API_TOKEN"`) {
		t.Fatalf("policy input missing expected keys: %s", encoded)
	}
}

// TestCollectServiceDatasetsListsLocationsWhenNoneConfigured checks that with
// no configured locations the collector lists each project's Cloud Run
// locations and collects the services in every one of them.
func TestCollectServiceDatasetsListsLocationsWhenNoneConfigured(t *testing.T) {
	api := &fakeServiceAPI{
		locationsByProject: map[string][]string{"project-a": {"europe-west2", "us-central1"}},
		servicesByLocation: map[string][]*runpb.Service{
			"project-a/europe-west2": {{Name: apiServiceName("project-a", "europe-west2", "one")}},
			"project-a/us-central1":  {{Name: apiServiceName("project-a", "us-central1", "two")}},
		},
	}

	datasets, err := CollectServiceDatasets(context.Background(), hclog.NewNullLogger(), api, []string{"project-a"}, nil)
	if err != nil {
		t.Fatalf("CollectServiceDatasets() error = %v", err)
	}
	if got := serviceNames(datasets); !slices.Equal(got, []string{"one", "two"}) {
		t.Fatalf("services = %v, want [one two]", got)
	}
	if datasets[1].Service.Location != "us-central1" {
		t.Errorf("location = %q, want the location it was listed in", datasets[1].Service.Location)
	}
}

// TestCollectServiceDatasetsUsesConfiguredLocations checks that configured
// locations are used as given, without listing the project's locations.
func TestCollectServiceDatasetsUsesConfiguredLocations(t *testing.T) {
	api := &fakeServiceAPI{
		servicesByLocation: map[string][]*runpb.Service{
			"project-a/europe-west2": {{Name: apiServiceName("project-a", "europe-west2", "one")}},
			"project-a/us-central1":  {{Name: apiServiceName("project-a", "us-central1", "not-in-scope")}},
		},
	}

	datasets, err := CollectServiceDatasets(context.Background(), hclog.NewNullLogger(), api, []string{"project-a"}, []string{"europe-west2"})
	if err != nil {
		t.Fatalf("CollectServiceDatasets() error = %v", err)
	}
	if api.listLocationsCalled {
		t.Error("ListLocations called although locations were configured")
	}
	if got := serviceNames(datasets); !slices.Equal(got, []string{"one"}) {
		t.Fatalf("services = %v, want [one]", got)
	}
}

// TestCollectServiceDatasetsKeepsGoingAfterErrors checks error handling: a
// project whose locations can't be listed, a location whose listing fails part
// way (its first services are kept), and a service whose IAM policy can't be
// read (it is skipped) are each reported in the joined error, while every
// other service is still collected.
func TestCollectServiceDatasetsKeepsGoingAfterErrors(t *testing.T) {
	partial := apiServiceName("project-a", "europe-west2", "listed-before-error")
	noIAM := apiServiceName("project-a", "us-central1", "no-iam")
	api := &fakeServiceAPI{
		locationsByProject: map[string][]string{"project-a": {"europe-west2", "us-central1"}},
		locationErrors:     map[string]error{"project-b": errors.New("permission denied on project-b")},
		servicesByLocation: map[string][]*runpb.Service{
			"project-a/europe-west2": {{Name: partial}},
			"project-a/us-central1":  {{Name: noIAM}, {Name: apiServiceName("project-a", "us-central1", "ok")}},
		},
		listErrors: map[string]error{"project-a/europe-west2": errors.New("page 2 failed")},
		iamErrors:  map[string]error{noIAM: errors.New("iam denied")},
	}

	datasets, err := CollectServiceDatasets(context.Background(), hclog.NewNullLogger(), api, []string{"project-a", "project-b"}, nil)
	if err == nil {
		t.Fatal("CollectServiceDatasets() error = nil, want the joined errors")
	}
	for _, want := range []string{"project-b", "page 2 failed", "iam denied"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
	if got := serviceNames(datasets); !slices.Equal(got, []string{"listed-before-error", "ok"}) {
		t.Fatalf("services = %v, want [listed-before-error ok]", got)
	}
}

// TestCollectServiceDatasetsEmptyScope checks that a project with no Cloud Run
// services yields no datasets and no error.
func TestCollectServiceDatasetsEmptyScope(t *testing.T) {
	api := &fakeServiceAPI{locationsByProject: map[string][]string{"project-a": {"europe-west2"}}}
	datasets, err := CollectServiceDatasets(context.Background(), hclog.NewNullLogger(), api, []string{"project-a"}, nil)
	if err != nil || len(datasets) != 0 {
		t.Fatalf("CollectServiceDatasets() = %v, %v; want no services and no error", datasets, err)
	}
}

func serviceNames(datasets []ServiceDataset) []string {
	names := make([]string, 0, len(datasets))
	for _, dataset := range datasets {
		names = append(names, dataset.Service.Name)
	}
	return names
}
