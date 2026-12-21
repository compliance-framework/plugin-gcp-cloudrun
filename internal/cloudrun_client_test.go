package internal

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	run "cloud.google.com/go/run/apiv2"
	"google.golang.org/api/option"
	runv1 "google.golang.org/api/run/v1"
)

// newTestServiceAPI runs the real Cloud Run clients against a local HTTP
// server, so request paths, pagination and response decoding are exercised.
func newTestServiceAPI(t *testing.T, handler http.HandlerFunc) ServiceAPI {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	// The v2 REST client takes a host; the v1 client a base path ending in "/".
	services, err := run.NewServicesRESTClient(context.Background(), option.WithEndpoint(server.URL), option.WithoutAuthentication())
	if err != nil {
		t.Fatalf("create services client: %v", err)
	}
	t.Cleanup(func() { _ = services.Close() })
	locations, err := runv1.NewService(context.Background(), option.WithEndpoint(server.URL+"/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatalf("create locations client: %v", err)
	}
	return &cloudRunServiceAPI{services: services, locations: locations}
}

func writeForbidden(w http.ResponseWriter) {
	// 403 is not retried by the clients.
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`{"error":{"code":403,"message":"forbidden","status":"PERMISSION_DENIED"}}`))
}

// TestListServicesFollowsPages checks that every page of a services listing is
// read, using the v2 path for the project and location.
func TestListServicesFollowsPages(t *testing.T) {
	api := newTestServiceAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/projects/project-a/locations/europe-west2/services" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("pageToken") == "" {
			_, _ = w.Write([]byte(`{"services":[{"name":"projects/project-a/locations/europe-west2/services/one"}],"nextPageToken":"page-2"}`))
			return
		}
		_, _ = w.Write([]byte(`{"services":[{"name":"projects/project-a/locations/europe-west2/services/two","ingress":"INGRESS_TRAFFIC_INTERNAL_ONLY"}]}`))
	})

	services, err := api.ListServices(context.Background(), "project-a", "europe-west2")
	if err != nil {
		t.Fatalf("ListServices() error = %v", err)
	}
	if len(services) != 2 || !strings.HasSuffix(services[1].GetName(), "/two") || services[1].GetIngress().String() != "INGRESS_TRAFFIC_INTERNAL_ONLY" {
		t.Fatalf("ListServices() = %v, want both pages decoded", services)
	}
}

// TestListServicesReturnsEarlierPagesOnError checks that when a later page of
// a listing fails, the services from the earlier pages are returned with the
// error.
func TestListServicesReturnsEarlierPagesOnError(t *testing.T) {
	api := newTestServiceAPI(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("pageToken") != "" {
			writeForbidden(w)
			return
		}
		_, _ = w.Write([]byte(`{"services":[{"name":"projects/project-a/locations/europe-west2/services/first-page"}],"nextPageToken":"page-2"}`))
	})

	services, err := api.ListServices(context.Background(), "project-a", "europe-west2")
	if err == nil {
		t.Fatal("ListServices() error = nil, want the second page's error")
	}
	if len(services) != 1 || !strings.HasSuffix(services[0].GetName(), "/first-page") {
		t.Fatalf("ListServices() = %v, want the first page's service", services)
	}
}

// TestListLocationsReturnsLocationIDs checks that locations come from the v1
// locations list of the project, as plain IDs, across pages.
func TestListLocationsReturnsLocationIDs(t *testing.T) {
	api := newTestServiceAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/projects/project-a/locations" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("pageToken") == "" {
			_, _ = w.Write([]byte(`{"locations":[{"name":"projects/project-a/locations/europe-west2","locationId":"europe-west2"}],"nextPageToken":"page-2"}`))
			return
		}
		_, _ = w.Write([]byte(`{"locations":[{"name":"projects/project-a/locations/us-central1","locationId":"us-central1"}]}`))
	})

	locations, err := api.ListLocations(context.Background(), "project-a")
	if err != nil {
		t.Fatalf("ListLocations() error = %v", err)
	}
	if !slices.Equal(locations, []string{"europe-west2", "us-central1"}) {
		t.Fatalf("ListLocations() = %v, want [europe-west2 us-central1]", locations)
	}
}

// TestServiceIAMBindingsRequestsVersion3 checks that the IAM policy is read
// with policy version 3 (needed for conditional bindings) from the service's
// getIamPolicy endpoint, and that bindings and conditions are decoded.
func TestServiceIAMBindingsRequestsVersion3(t *testing.T) {
	api := newTestServiceAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/projects/project-a/locations/europe-west2/services/one:getIamPolicy" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if got := r.URL.Query().Get("options.requestedPolicyVersion"); got != "3" {
			t.Errorf("requestedPolicyVersion = %q, want 3", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":3,"bindings":[{"role":"roles/run.invoker","members":["allUsers"],"condition":{"expression":"request.time < timestamp(\"2027-01-01T00:00:00Z\")"}}]}`))
	})

	bindings, err := api.ServiceIAMBindings(context.Background(), "projects/project-a/locations/europe-west2/services/one")
	if err != nil {
		t.Fatalf("ServiceIAMBindings() error = %v", err)
	}
	if len(bindings) != 1 || bindings[0].Role != "roles/run.invoker" || !slices.Equal(bindings[0].Members, []string{"allUsers"}) || bindings[0].Condition == "" {
		t.Fatalf("ServiceIAMBindings() = %+v", bindings)
	}
}
