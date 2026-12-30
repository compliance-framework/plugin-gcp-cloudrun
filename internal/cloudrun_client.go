package internal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/googleapis/gax-go/v2"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	runv1 "google.golang.org/api/run/v1"
	run "google.golang.org/api/run/v2"
)

// IAMBinding is one role binding from a service's IAM policy.
type IAMBinding struct {
	Role    string   `json:"role"`
	Members []string `json:"members"`
	// Condition is the binding's CEL expression, if it has one.
	Condition string `json:"condition,omitempty"`
}

// CloudRunAPI is the subset of the Cloud Run Admin API the collector needs.
// It exists so collection can be tested without real GCP credentials.
type CloudRunAPI interface {
	// ListLocations returns the IDs of the locations Cloud Run offers the
	// project. If listing fails part way through, it returns the locations read
	// so far along with the error.
	ListLocations(ctx context.Context, projectID string) ([]string, error)
	// ListServices returns the services in one location of a project. If the
	// listing fails part way through or is incomplete, it returns the services
	// read so far along with an error.
	ListServices(ctx context.Context, projectID, location string) ([]*run.GoogleCloudRunV2Service, error)
	// ServiceIAMBindings returns the IAM bindings set on a service, given its
	// full resource name.
	ServiceIAMBindings(ctx context.Context, resourceName string) ([]IAMBinding, error)
}

// Limits on Cloud Run calls. The client itself never retries and sets no
// timeout, so without these a single 503 would lose a service and one hanging
// call could use up the whole run's time.
const (
	maxCallAttempts      = 5
	listLocationsTimeout = 30 * time.Second // all pages of one project
	listServicesTimeout  = time.Minute      // all pages of one location
	iamPolicyTimeout     = 30 * time.Second
)

// iamPolicyVersion is the version needed to read conditional bindings.
const iamPolicyVersion = 3

type cloudRunAPI struct {
	// v1 is used only to list locations, which v2 has no method for.
	v1 *runv1.APIService
	v2 *run.Service

	backoff          gax.Backoff
	locationsTimeout time.Duration
	servicesTimeout  time.Duration
	iamTimeout       time.Duration
}

// NewCloudRunAPI returns a CloudRunAPI that authenticates with Application
// Default Credentials.
func NewCloudRunAPI(ctx context.Context) (CloudRunAPI, error) {
	return newCloudRunAPI(ctx)
}

func newCloudRunAPI(ctx context.Context, opts ...option.ClientOption) (*cloudRunAPI, error) {
	v1, err := runv1.NewService(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("create Cloud Run v1 client: %w", err)
	}
	v2, err := run.NewService(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("create Cloud Run v2 client: %w", err)
	}
	return &cloudRunAPI{
		v1:               v1,
		v2:               v2,
		backoff:          gax.Backoff{Initial: 500 * time.Millisecond, Max: 5 * time.Second, Multiplier: 2},
		locationsTimeout: listLocationsTimeout,
		servicesTimeout:  listServicesTimeout,
		iamTimeout:       iamPolicyTimeout,
	}, nil
}

func (c *cloudRunAPI) ListLocations(ctx context.Context, projectID string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.locationsTimeout)
	defer cancel()

	locations := make([]string, 0)
	pageToken := ""
	for {
		page, err := withRetry(ctx, c.backoff, func() (*runv1.ListLocationsResponse, error) {
			return c.v1.Projects.Locations.List("projects/" + projectID).PageToken(pageToken).Context(ctx).Do()
		})
		if err != nil {
			return locations, err
		}
		for _, location := range page.Locations {
			if location != nil && location.LocationId != "" {
				locations = append(locations, location.LocationId)
			}
		}
		if pageToken = page.NextPageToken; pageToken == "" {
			return locations, nil
		}
	}
}

func (c *cloudRunAPI) ListServices(ctx context.Context, projectID, location string) ([]*run.GoogleCloudRunV2Service, error) {
	ctx, cancel := context.WithTimeout(ctx, c.servicesTimeout)
	defer cancel()

	parent := fmt.Sprintf("projects/%s/locations/%s", projectID, location)
	services := make([]*run.GoogleCloudRunV2Service, 0)
	var unreachable []string
	pageToken := ""
	for {
		page, err := withRetry(ctx, c.backoff, func() (*run.GoogleCloudRunV2ListServicesResponse, error) {
			return c.v2.Projects.Locations.Services.List(parent).PageToken(pageToken).Context(ctx).Do()
		})
		if err != nil {
			return services, errors.Join(err, unreachableError(unreachable))
		}
		services = append(services, page.Services...)
		unreachable = append(unreachable, page.Unreachable...)
		if pageToken = page.NextPageToken; pageToken == "" {
			return services, unreachableError(unreachable)
		}
	}
}

// unreachableError reports a successful listing that left locations out.
func unreachableError(locations []string) error {
	if len(locations) == 0 {
		return nil
	}
	return fmt.Errorf("incomplete listing, unreachable: %s", strings.Join(locations, ", "))
}

func (c *cloudRunAPI) ServiceIAMBindings(ctx context.Context, resourceName string) ([]IAMBinding, error) {
	ctx, cancel := context.WithTimeout(ctx, c.iamTimeout)
	defer cancel()

	policy, err := withRetry(ctx, c.backoff, func() (*run.GoogleIamV1Policy, error) {
		return c.v2.Projects.Locations.Services.GetIamPolicy(resourceName).
			OptionsRequestedPolicyVersion(iamPolicyVersion).Context(ctx).Do()
	})
	if err != nil {
		return nil, err
	}

	bindings := make([]IAMBinding, 0, len(policy.Bindings))
	for _, binding := range policy.Bindings {
		if binding == nil {
			continue
		}
		entry := IAMBinding{
			Role:    binding.Role,
			Members: append([]string{}, binding.Members...),
		}
		if binding.Condition != nil {
			entry.Condition = binding.Condition.Expression
		}
		bindings = append(bindings, entry)
	}
	return bindings, nil
}

// withRetry runs a read-only call, retrying temporary failures up to
// maxCallAttempts times or until ctx ends. backoff is a copy, so every call
// starts from the initial wait.
func withRetry[T any](ctx context.Context, backoff gax.Backoff, call func() (T, error)) (T, error) {
	for attempt := 1; ; attempt++ {
		result, err := call()
		if err == nil || attempt == maxCallAttempts || !isRetryable(err) {
			return result, err
		}
		if sleepErr := gax.Sleep(ctx, backoff.Pause()); sleepErr != nil {
			return result, fmt.Errorf("%w while retrying: %w", sleepErr, err)
		}
	}
}

func isRetryable(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var apiErr *googleapi.Error
	if errors.As(err, &apiErr) {
		return slices.Contains([]int{
			http.StatusRequestTimeout,
			http.StatusTooManyRequests,
			http.StatusInternalServerError,
			http.StatusBadGateway,
			http.StatusServiceUnavailable,
			http.StatusGatewayTimeout,
		}, apiErr.Code)
	}
	// Connection failures, and responses cut off part way.
	var urlErr *url.Error
	return errors.As(err, &urlErr) || errors.Is(err, io.ErrUnexpectedEOF)
}
