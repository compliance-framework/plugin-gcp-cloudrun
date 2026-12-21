package internal

import (
	"context"
	"errors"

	"cloud.google.com/go/iam/apiv1/iampb"
	run "cloud.google.com/go/run/apiv2"
	"cloud.google.com/go/run/apiv2/runpb"
	"google.golang.org/api/iterator"
	runv1 "google.golang.org/api/run/v1"
)

// IAMBinding is one role binding from a service's IAM policy.
type IAMBinding struct {
	Role      string   `json:"role"`
	Members   []string `json:"members"`
	Condition string   `json:"condition,omitempty"`
}

// ServiceAPI is the subset of the Cloud Run Admin API the collector needs.
// It exists so collection can be tested without real GCP credentials.
type ServiceAPI interface {
	// ListLocations returns the IDs of the project's Cloud Run locations
	// (e.g. "europe-west2"). If listing fails part way through, it returns
	// the locations read so far along with the error.
	ListLocations(ctx context.Context, projectID string) ([]string, error)
	// ListServices returns the services in one project and location. If
	// listing fails part way through, it returns the services read so far
	// along with the error.
	ListServices(ctx context.Context, projectID string, location string) ([]*runpb.Service, error)
	// ServiceIAMBindings returns the IAM bindings of a service, given its
	// full resource name as the API returned it.
	ServiceIAMBindings(ctx context.Context, serviceName string) ([]IAMBinding, error)
}

type cloudRunServiceAPI struct {
	services  *run.ServicesClient
	locations *runv1.APIService
}

// NewCloudRunServiceAPI returns a ServiceAPI backed by the Cloud Run Admin API
// (v2 for services, v1 for locations, since v2 has no locations list). Both
// clients authenticate with Application Default Credentials.
func NewCloudRunServiceAPI(ctx context.Context) (ServiceAPI, func() error, error) {
	services, err := run.NewServicesRESTClient(ctx)
	if err != nil {
		return nil, nil, err
	}
	locations, err := runv1.NewService(ctx)
	if err != nil {
		_ = services.Close()
		return nil, nil, err
	}
	return &cloudRunServiceAPI{services: services, locations: locations}, services.Close, nil
}

func (c *cloudRunServiceAPI) ListLocations(ctx context.Context, projectID string) ([]string, error) {
	locations := make([]string, 0)
	err := c.locations.Projects.Locations.List("projects/"+projectID).Pages(ctx, func(page *runv1.ListLocationsResponse) error {
		for _, location := range page.Locations {
			if location == nil || location.LocationId == "" {
				continue
			}
			locations = append(locations, location.LocationId)
		}
		return nil
	})
	return locations, err
}

func (c *cloudRunServiceAPI) ListServices(ctx context.Context, projectID string, location string) ([]*runpb.Service, error) {
	it := c.services.ListServices(ctx, &runpb.ListServicesRequest{
		Parent: "projects/" + projectID + "/locations/" + location,
	})
	services := make([]*runpb.Service, 0)
	for {
		service, err := it.Next()
		if errors.Is(err, iterator.Done) {
			return services, nil
		}
		if err != nil {
			return services, err
		}
		services = append(services, service)
	}
}

func (c *cloudRunServiceAPI) ServiceIAMBindings(ctx context.Context, serviceName string) ([]IAMBinding, error) {
	// Version 3 is required to read policies that contain conditional bindings.
	policy, err := c.services.GetIamPolicy(ctx, &iampb.GetIamPolicyRequest{
		Resource: serviceName,
		Options:  &iampb.GetPolicyOptions{RequestedPolicyVersion: 3},
	})
	if err != nil {
		return nil, err
	}

	bindings := make([]IAMBinding, 0, len(policy.GetBindings()))
	for _, binding := range policy.GetBindings() {
		if binding == nil {
			continue
		}
		entry := IAMBinding{
			Role:    binding.GetRole(),
			Members: append([]string(nil), binding.GetMembers()...),
		}
		if condition := binding.GetCondition(); condition != nil {
			entry.Condition = condition.GetExpression()
		}
		bindings = append(bindings, entry)
	}
	return bindings, nil
}
