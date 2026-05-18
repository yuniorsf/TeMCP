// Package telemetry registers and exposes Prometheus metrics for the server.
package telemetry

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Metrics holds all registered Prometheus counters and histograms.
type Metrics struct {
	ToolCallsTotal    *prometheus.CounterVec
	ToolErrorsTotal   *prometheus.CounterVec
	PolicyDenials     *prometheus.CounterVec
	ToolDurationSecs  *prometheus.HistogramVec
}

// New registers metrics and returns a Metrics instance.
// Call once at startup; panics if registration fails (programmer error).
func New(reg prometheus.Registerer) *Metrics {
	if reg == nil {
		reg = prometheus.DefaultRegisterer
	}
	factory := promauto.With(reg)

	return &Metrics{
		ToolCallsTotal: factory.NewCounterVec(prometheus.CounterOpts{
			Namespace: "temcp",
			Name:      "tool_calls_total",
			Help:      "Total number of tool invocations by tool name and outcome.",
		}, []string{"tool", "outcome"}),

		ToolErrorsTotal: factory.NewCounterVec(prometheus.CounterOpts{
			Namespace: "temcp",
			Name:      "tool_errors_total",
			Help:      "Total number of tool invocation errors.",
		}, []string{"tool"}),

		PolicyDenials: factory.NewCounterVec(prometheus.CounterOpts{
			Namespace: "temcp",
			Name:      "policy_denials_total",
			Help:      "Number of plans denied by OPA policy.",
		}, []string{"workspace"}),

		ToolDurationSecs: factory.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "temcp",
			Name:      "tool_duration_seconds",
			Help:      "Latency of tool execution in seconds.",
			Buckets:   prometheus.DefBuckets,
		}, []string{"tool"}),
	}
}
