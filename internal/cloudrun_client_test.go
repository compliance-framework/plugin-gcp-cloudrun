package internal

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/googleapis/gax-go/v2"
	"github.com/hashicorp/go-hclog"
	"google.golang.org/api/option"
)

// newTestAPI returns the real client talking to a local HTTP server that
// answers with handler, with short waits between retries.
func newTestAPI(t *testing.T, handler http.HandlerFunc) *cloudRunAPI {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	api, err := newCloudRunAPI(context.Background(), option.WithEndpoint(server.URL), option.WithoutAuthentication())
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	api.backoff = gax.Backoff{Initial: time.Millisecond, Max: time.Millisecond}
	return api
}

// respond writes a JSON response. Failed writes show up as client errors.
func respond(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// TestListLocationsFollowsPages checks that locations come from the v1 API, that
// every page is read, and that a later page's error keeps the earlier ones.
func TestListLocationsFollowsPages(t *testing.T) {
	var failLastPage bool
	api := newTestAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/projects/project-a/locations" {
			t.Errorf("request path = %q", r.URL.Path)
		}
		switch {
		case r.URL.Query().Get("pageToken") == "":
			respond(w, http.StatusOK, `{"locations":[{"locationId":"europe-west1"}],"nextPageToken":"page-2"}`)
		case failLastPage:
			respond(w, http.StatusForbidden, `{}`)
		default:
			respond(w, http.StatusOK, `{"locations":[{"locationId":"us-central1"}]}`)
		}
	})

	got, err := api.ListLocations(context.Background(), "project-a")
	if err != nil || !slices.Equal(got, []string{"europe-west1", "us-central1"}) {
		t.Errorf("ListLocations() = %v, %v; want both pages", got, err)
	}

	failLastPage = true
	got, err = api.ListLocations(context.Background(), "project-a")
	if err == nil || !slices.Equal(got, []string{"europe-west1"}) {
		t.Errorf("ListLocations() = %v, %v; want the first page and an error", got, err)
	}
}

// TestListServicesFollowsPages checks the request made for a location, that
// every page is read and response fields are mapped, and that a later page's
// error keeps the earlier services.
func TestListServicesFollowsPages(t *testing.T) {
	var failLastPage bool
	api := newTestAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/projects/project-a/locations/europe-west1/services" {
			t.Errorf("request path = %q", r.URL.Path)
		}
		switch {
		case r.URL.Query().Get("pageToken") == "":
			respond(w, http.StatusOK, `{"services":[{"name":"one","ingress":"INGRESS_TRAFFIC_ALL","invokerIamDisabled":true,
				"template":{"serviceAccount":"sa","containers":[{"name":"app","env":[{"name":"A","valueSource":{"secretKeyRef":{"secret":"s"}}}]}]}}],
				"nextPageToken":"page-2"}`)
		case failLastPage:
			respond(w, http.StatusForbidden, `{}`)
		default:
			respond(w, http.StatusOK, `{"services":[{"name":"two"}]}`)
		}
	})

	got, err := api.ListServices(context.Background(), "project-a", "europe-west1")
	if err != nil || len(got) != 2 || got[0].Name != "one" || got[1].Name != "two" {
		t.Fatalf("ListServices() = %+v, %v; want both pages", got, err)
	}
	if got[0].Ingress != "INGRESS_TRAFFIC_ALL" || !got[0].InvokerIamDisabled || got[0].Template.ServiceAccount != "sa" ||
		got[0].Template.Containers[0].Env[0].ValueSource.SecretKeyRef == nil {
		t.Errorf("service = %+v, want its fields mapped", got[0])
	}

	failLastPage = true
	got, err = api.ListServices(context.Background(), "project-a", "europe-west1")
	if err == nil || len(got) != 1 || got[0].Name != "one" {
		t.Errorf("ListServices() = %+v, %v; want the first page and an error", got, err)
	}
}

// TestListServicesReportsUnreachable checks that a successful response that
// says it left locations out is an error, and that its services are kept.
func TestListServicesReportsUnreachable(t *testing.T) {
	api := newTestAPI(t, func(w http.ResponseWriter, _ *http.Request) {
		respond(w, http.StatusOK, `{"services":[{"name":"one"}],"unreachable":["europe-west1"]}`)
	})

	got, err := api.ListServices(context.Background(), "project-a", "europe-west1")
	if len(got) != 1 {
		t.Errorf("ListServices() = %+v, want the service that was read", got)
	}
	if err == nil || !strings.Contains(err.Error(), "unreachable: europe-west1") {
		t.Errorf("ListServices() error = %v, want the unreachable location", err)
	}
}

// TestServiceIAMBindings checks that the policy is requested as version 3,
// without which conditional bindings can't be read, and that role, members and
// condition are mapped.
func TestServiceIAMBindings(t *testing.T) {
	const name = "projects/project-a/locations/europe-west1/services/checkout"
	api := newTestAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/"+name+":getIamPolicy" {
			t.Errorf("request path = %q", r.URL.Path)
		}
		if got := r.URL.Query().Get("options.requestedPolicyVersion"); got != "3" {
			t.Errorf("requested policy version = %q, want 3", got)
		}
		respond(w, http.StatusOK, `{"version":3,"bindings":[
			{"role":"roles/run.invoker","members":["allUsers"]},
			{"role":"roles/run.viewer"},
			{"role":"roles/run.admin","members":["user:a@example.com"],"condition":{"title":"t","expression":"request.time < x"}}
		]}`)
	})

	got, err := api.ServiceIAMBindings(context.Background(), name)
	if err != nil {
		t.Fatalf("ServiceIAMBindings() error = %v", err)
	}
	want := []IAMBinding{
		{Role: "roles/run.invoker", Members: []string{"allUsers"}},
		{Role: "roles/run.viewer", Members: []string{}}, // not nil: it must be [] in the input
		{Role: "roles/run.admin", Members: []string{"user:a@example.com"}, Condition: "request.time < x"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ServiceIAMBindings() = %+v, want %+v", got, want)
	}
}

// TestRetries checks that a temporary failure is retried and succeeds, that a
// permanent one is not retried, and that a dropped connection is retried up to
// the limit.
func TestRetries(t *testing.T) {
	for name, test := range map[string]struct {
		handler      func(w http.ResponseWriter, attempt int32)
		wantAttempts int32
		wantErr      bool
	}{
		"recovers after 503 and 429": {
			handler: func(w http.ResponseWriter, attempt int32) {
				respond(w, []int{http.StatusServiceUnavailable, http.StatusTooManyRequests, http.StatusOK}[attempt-1], `{}`)
			},
			wantAttempts: 3,
		},
		"403 is final": {
			handler:      func(w http.ResponseWriter, _ int32) { respond(w, http.StatusForbidden, `{}`) },
			wantAttempts: 1,
			wantErr:      true,
		},
		"dropped connections are limited": {
			handler:      func(http.ResponseWriter, int32) { panic(http.ErrAbortHandler) },
			wantAttempts: maxCallAttempts,
			wantErr:      true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			var attempts atomic.Int32
			api := newTestAPI(t, func(w http.ResponseWriter, r *http.Request) {
				// Close each connection, so that Go's HTTP transport doesn't add
				// retries of its own on a reused one.
				w.Header().Set("Connection", "close")
				test.handler(w, attempts.Add(1))
			})
			_, err := api.ServiceIAMBindings(context.Background(), "projects/p/locations/l/services/s")
			if (err != nil) != test.wantErr {
				t.Errorf("error = %v, want error: %v", err, test.wantErr)
			}
			if got := attempts.Load(); got != test.wantAttempts {
				t.Errorf("attempts = %d, want %d", got, test.wantAttempts)
			}
		})
	}
}

// TestRetryWaitEndsWithTheContext checks that waiting to retry stops at the
// deadline, and that the error still says what kept failing.
func TestRetryWaitEndsWithTheContext(t *testing.T) {
	api := newTestAPI(t, func(w http.ResponseWriter, _ *http.Request) {
		respond(w, http.StatusServiceUnavailable, `{"error":{"code":503,"message":"backend down"}}`)
	})
	api.backoff = gax.Backoff{Initial: time.Hour, Max: time.Hour}
	api.iamTimeout = 100 * time.Millisecond

	_, err := api.ServiceIAMBindings(context.Background(), "projects/p/locations/l/services/s")
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "backend down") {
		t.Errorf("error = %v, want the deadline and the 503", err)
	}
}

// TestCollectContinuesPastAnUnhealthyService checks, with the real client, that
// a service whose IAM read keeps returning 503 or never answers doesn't stop
// the others from being collected.
func TestCollectContinuesPastAnUnhealthyService(t *testing.T) {
	for name, unhealthy := range map[string]http.HandlerFunc{
		"503":   func(w http.ResponseWriter, _ *http.Request) { respond(w, http.StatusServiceUnavailable, `{}`) },
		"hangs": func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
	} {
		t.Run(name, func(t *testing.T) {
			api := newTestAPI(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/services/unhealthy:getIamPolicy"):
					unhealthy(w, r)
				case strings.HasSuffix(r.URL.Path, ":getIamPolicy"):
					respond(w, http.StatusOK, `{}`)
				default:
					respond(w, http.StatusOK, `{"services":[{"name":"projects/p/locations/l/services/unhealthy"},
						{"name":"projects/p/locations/l/services/healthy"}]}`)
				}
			})
			api.iamTimeout = 200 * time.Millisecond

			// Fallback so the test fails rather than hangs if the limits are lost.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			datasets, err := CollectServiceDatasets(ctx, hclog.NewNullLogger(), api, []string{"project-a"}, []string{"europe-west1"})
			if err == nil || !strings.Contains(err.Error(), "services/unhealthy") {
				t.Errorf("error = %v, want one naming the unhealthy service", err)
			}
			if len(datasets) != 1 || datasets[0].Service.Name != "healthy" {
				t.Errorf("collected %+v, want the healthy service", datasets)
			}
			if ctx.Err() != nil {
				t.Error("collection ran until the caller's deadline")
			}
		})
	}
}

// TestListingsTimeOutWhenTheServerHangs checks that both listings give up on a
// server that never answers, using their own timeouts.
func TestListingsTimeOutWhenTheServerHangs(t *testing.T) {
	api := newTestAPI(t, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	api.locationsTimeout = 50 * time.Millisecond
	api.servicesTimeout = 50 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := api.ListLocations(ctx, "project-a"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("ListLocations() error = %v, want a timeout", err)
	}
	if _, err := api.ListServices(ctx, "project-a", "europe-west1"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("ListServices() error = %v, want a timeout", err)
	}
	if ctx.Err() != nil {
		t.Error("calls ran until the caller's deadline")
	}
}
