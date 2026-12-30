package internal

import (
	"context"
	"errors"
	"fmt"
	"strings"

	policyManager "github.com/compliance-framework/agent/policy-manager"
	"github.com/compliance-framework/agent/runner"
	"github.com/compliance-framework/agent/runner/proto"
	"github.com/hashicorp/go-hclog"
)

// EvaluationDependencies is what running policies needs besides the resources.
type EvaluationDependencies struct {
	Logger    hclog.Logger
	ApiHelper runner.ApiHelper
	// PolicyData reaches the policies as data.<key>.
	PolicyData map[string]interface{}
	// PolicyLabels are extra labels added to every piece of evidence.
	PolicyLabels map[string]string
}

// EvaluateServicePolicies runs every policy path against each service and sends
// the evidence. A policy that can't be evaluated doesn't stop the others; its
// error is returned at the end. A failure to send evidence stops the run and is
// returned with the errors before it.
func EvaluateServicePolicies(ctx context.Context, deps EvaluationDependencies, policyPaths []string, services []ServiceDataset) error {
	var accumulatedErrors error

	for _, service := range services {
		name := service.Service.ResourceName

		evidences, err := generateServiceEvidences(ctx, deps, policyPaths, service)
		if err != nil {
			deps.Logger.Error("unable to evaluate policies", "service", name, "error", err)
			accumulatedErrors = errors.Join(accumulatedErrors, fmt.Errorf("evaluate policies for service %s: %w", name, err))
		}
		if len(evidences) == 0 {
			continue
		}
		if err := deps.ApiHelper.CreateEvidence(ctx, evidences); err != nil {
			deps.Logger.Error("unable to send evidence", "service", name, "error", err)
			return errors.Join(accumulatedErrors, fmt.Errorf("send evidence for service %s: %w", name, err))
		}
	}

	return accumulatedErrors
}

// generateServiceEvidences returns the evidence from the policies that could be
// evaluated, along with the errors from those that couldn't.
func generateServiceEvidences(ctx context.Context, deps EvaluationDependencies, policyPaths []string, service ServiceDataset) ([]*proto.Evidence, error) {
	input, err := BuildServicePolicyInput(service)
	if err != nil {
		return nil, fmt.Errorf("build policy input: %w", err)
	}
	evidenceContext := BuildServiceEvidenceContext(service.Service, deps.PolicyLabels)

	evidences := make([]*proto.Evidence, 0)
	var accumulatedErrors error
	for _, policyPath := range policyPaths {
		processor := policyManager.NewPolicyProcessor(
			deps.Logger,
			evidenceContext.Labels,
			evidenceContext.Subjects,
			evidenceContext.Components,
			evidenceContext.Inventory,
			OriginActors(),
			nil, // activities: the processor adds its own
			deps.PolicyData,
		)
		results, err := processor.GenerateResults(ctx, policyPath, input)
		evidences = append(evidences, results...)
		accumulatedErrors = errors.Join(accumulatedErrors, err)
	}

	prefixEvidenceTitles(evidences, service.Service.Name)
	return evidences, accumulatedErrors
}

// prefixEvidenceTitles puts the resource's name in front of each policy title,
// so evidence for different resources can be told apart in a list.
func prefixEvidenceTitles(evidences []*proto.Evidence, prefix string) {
	for _, evidence := range evidences {
		if title := strings.TrimSpace(evidence.GetTitle()); title != "" {
			evidence.Title = prefix + " | " + title
		} else {
			evidence.Title = prefix
		}
	}
}
