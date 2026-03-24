package metrics

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics holds all Prometheus instruments for ZeroTrustGate.
type Metrics struct {
	RequestsTotal   *prometheus.CounterVec
	RequestDuration *prometheus.HistogramVec
	LayerBlocks     *prometheus.CounterVec
	BannedIPs       prometheus.Counter
	HoneypotHits    prometheus.Counter
	TokenThefts     prometheus.Counter
	ActiveConns     prometheus.Gauge
}

// New creates and registers all Prometheus metrics.
func New() *Metrics {
	return &Metrics{
		RequestsTotal: promauto.NewCounterVec(prometheus.CounterOpts{
			Namespace: "ztg",
			Name:      "requests_total",
			Help:      "Total number of gateway requests, partitioned by method, path, and status.",
		}, []string{"method", "path", "status"}),

		RequestDuration: promauto.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "ztg",
			Name:      "request_duration_seconds",
			Help:      "End-to-end request duration in seconds.",
			Buckets:   []float64{.001, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5},
		}, []string{"method", "path"}),

		LayerBlocks: promauto.NewCounterVec(prometheus.CounterOpts{
			Namespace: "ztg",
			Name:      "layer_blocks_total",
			Help:      "Total requests blocked, partitioned by security layer.",
		}, []string{"layer", "reason"}),

		BannedIPs: promauto.NewCounter(prometheus.CounterOpts{
			Namespace: "ztg",
			Name:      "banned_ips_total",
			Help:      "Total IPs automatically banned by honeypot or reputation.",
		}),

		HoneypotHits: promauto.NewCounter(prometheus.CounterOpts{
			Namespace: "ztg",
			Name:      "honeypot_hits_total",
			Help:      "Total honeypot trap activations.",
		}),

		TokenThefts: promauto.NewCounter(prometheus.CounterOpts{
			Namespace: "ztg",
			Name:      "token_thefts_total",
			Help:      "Total JWT fingerprint mismatches (stolen token detections).",
		}),

		ActiveConns: promauto.NewGauge(prometheus.GaugeOpts{
			Namespace: "ztg",
			Name:      "active_connections",
			Help:      "Number of currently active TLS connections.",
		}),
	}
}

// Handler returns the Prometheus metrics HTTP handler.
func (m *Metrics) Handler() http.Handler {
	return promhttp.Handler()
}
