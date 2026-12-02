package decisions

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/apiclient"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/kdwils/envoy-proxy-bouncer/config"
	"github.com/kdwils/envoy-proxy-bouncer/pkg/crowdsec"
	"github.com/kdwils/envoy-proxy-bouncer/recorder"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCache(t *testing.T) *Cache {
	t.Helper()
	dc, err := NewCache(config.Bouncer{ApiKey: "test-key", LAPIURL: "http://localhost:8080"}, nil, nil)
	require.NoError(t, err)
	return dc
}

func newCacheWithMetrics(t *testing.T) (*Cache, *crowdsec.MetricsService) {
	t.Helper()
	metricsService, err := crowdsec.NewMetricsService(crowdsec.MetricsConfig{
		APIClient:   &apiclient.ApiClient{},
		Name:        "test-bouncer",
		BouncerType: "test-bouncer-type",
		Version:     "v1.0.0",
	})
	require.NoError(t, err)
	dc, err := NewCache(config.Bouncer{ApiKey: "test-key", LAPIURL: "http://localhost:8080"}, metricsService, nil)
	require.NoError(t, err)
	return dc, metricsService
}

func TestCache_GetDecisionBeforeInitialSync(t *testing.T) {
	dc := newCache(t)
	got, err := dc.GetDecision(t.Context(), "192.0.2.1")
	require.ErrorContains(t, err, "initial decision sync")
	assert.Nil(t, got)

	dc.syncComplete.Store(true)
	got, err = dc.GetDecision(t.Context(), "192.0.2.1")
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestCache_GetDecision(t *testing.T) {
	t.Run("empty ip", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		got, err := dc.GetDecision(t.Context(), "")
		require.Error(t, err)
		assert.Nil(t, got)
	})

	t.Run("empty cache returns nil", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.cidrs.Store(dc.buildIndex(t.Context()))
		got, err := dc.GetDecision(t.Context(), "192.168.1.1")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("decision found in cache", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		decision := models.Decision{Value: new("192.168.1.100"), Type: new("ban")}
		dc.decisions.Set("192.168.1.100", decision)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "192.168.1.100")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, decision, *got)
	})

	t.Run("decision not found in cache", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.decisions.Set("192.168.1.100", models.Decision{Value: new("192.168.1.100"), Type: new("ban")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "192.168.1.99")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("exact ipv4 match", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("192.168.1.100"), Type: new("ban")}
		dc.decisions.Set("192.168.1.100", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "192.168.1.100")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("exact ipv6 match", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("2001:db8::1"), Type: new("captcha")}
		dc.decisions.Set("2001:db8::1", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "2001:db8::1")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("ipv4 cidr match", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("10.0.0.0/8"), Type: new("ban"), Scope: new("Range")}
		dc.decisions.Set("10.0.0.0/8", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.1.2.3")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("ipv6 cidr match", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("2001:db8::/32"), Type: new("ban"), Scope: new("Range")}
		dc.decisions.Set("2001:db8::/32", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "2001:db8::abcd")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("no match", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.decisions.Set("10.0.0.0/8", models.Decision{Value: new("10.0.0.0/8"), Type: new("ban"), Scope: new("Range")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "172.16.0.1")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("exact ip overrides cidr", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.decisions.Set("10.0.0.0/8", models.Decision{Value: new("10.0.0.0/8"), Type: new("ban"), Scope: new("Range")})
		want := models.Decision{Value: new("10.0.0.50"), Type: new("captcha"), Scope: new("Ip")}
		dc.decisions.Set("10.0.0.50", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.0.0.50")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("more specific cidr overrides broader", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.decisions.Set("10.0.0.0/8", models.Decision{Value: new("10.0.0.0/8"), Type: new("ban"), Scope: new("Range")})
		want := models.Decision{Value: new("10.1.0.0/16"), Type: new("captcha"), Scope: new("Range")}
		dc.decisions.Set("10.1.0.0/16", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.1.5.5")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("invalid decision value is ignored", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("1.2.3.4"), Type: new("ban")}
		dc.decisions.Set("1.2.3.4", want)
		dc.decisions.Set("bad-key", models.Decision{Value: new("not-an-ip"), Type: new("ban")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "1.2.3.4")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)

		got2, err := dc.GetDecision(t.Context(), "not-an-ip")
		require.NoError(t, err)
		assert.Nil(t, got2)
	})

	t.Run("invalid ip format returns nil", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.decisions.Set("1.2.3.4", models.Decision{Value: new("1.2.3.4"), Type: new("ban")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "not-an-ip")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("rebuild after delete removes entry", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.decisions.Set("192.168.1.100", models.Decision{Value: new("192.168.1.100"), Type: new("ban")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))
		dc.decisions.Delete("192.168.1.100")
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "192.168.1.100")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("ipv4 mapped ipv6 cidr normalized", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("::ffff:10.0.0.0/104"), Type: new("ban"), Scope: new("Range")}
		dc.decisions.Set("::ffff:10.0.0.0/104", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.5.5.5")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("ipv4 mapped ipv6 cidr with bits less than 96 skipped", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.decisions.Set("::ffff:10.0.0.0/64", models.Decision{Value: new("::ffff:10.0.0.0/64"), Type: new("ban"), Scope: new("Range")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.5.5.5")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("host prefix range decision skipped from cidr index", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.decisions.Set("10.0.0.1/32", models.Decision{Value: new("10.0.0.1/32"), Type: new("ban"), Scope: new("Range")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.0.0.1")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("ipv6 host prefix range decision skipped from cidr index", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.decisions.Set("2001:db8::1/128", models.Decision{Value: new("2001:db8::1/128"), Type: new("ban"), Scope: new("Range")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "2001:db8::1")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("ip scope decision with cidr value excluded from cidr index", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.decisions.Set("10.0.0.0/8", models.Decision{Value: new("10.0.0.0/8"), Type: new("ban"), Scope: new("Ip")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.5.5.5")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("nil decision value skipped", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.decisions.Set("nil-key", models.Decision{Value: nil, Type: new("ban"), Scope: new("Range")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.0.0.1")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("empty decision value skipped", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.decisions.Set("empty-key", models.Decision{Value: new(""), Type: new("ban"), Scope: new("Range")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.0.0.1")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("whitespace decision value skipped", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.decisions.Set("ws-key", models.Decision{Value: new("   "), Type: new("ban"), Scope: new("Range")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.0.0.1")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("host bits normalized in cidr value", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("10.5.0.0/8"), Type: new("ban"), Scope: new("Range")}
		dc.decisions.Set("10.5.0.0/8", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.1.2.3")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("overlapping ipv6 cidrs longest prefix match", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.decisions.Set("2001:db8::/32", models.Decision{Value: new("2001:db8::/32"), Type: new("ban"), Scope: new("Range")})
		want := models.Decision{Value: new("2001:db8:1::/48"), Type: new("captcha"), Scope: new("Range")}
		dc.decisions.Set("2001:db8:1::/48", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "2001:db8:1::5")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("nil cidrs table falls through to nil result", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.decisions.Set("10.0.0.0/8", models.Decision{Value: new("10.0.0.0/8"), Type: new("ban"), Scope: new("Range")})

		got, err := dc.GetDecision(t.Context(), "10.5.5.5")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("rebuild after cidr deletion removes from index", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		ban := models.Decision{Value: new("10.0.0.0/8"), Type: new("ban"), Scope: new("Range")}
		captcha := models.Decision{Value: new("172.16.0.0/12"), Type: new("captcha"), Scope: new("Range")}
		dc.decisions.Set("10.0.0.0/8", ban)
		dc.decisions.Set("172.16.0.0/12", captcha)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.1.1.1")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, ban, *got)

		got2, err := dc.GetDecision(t.Context(), "172.16.5.5")
		require.NoError(t, err)
		require.NotNil(t, got2)
		assert.Equal(t, captcha, *got2)

		dc.decisions.Delete("10.0.0.0/8")
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got3, err := dc.GetDecision(t.Context(), "10.1.1.1")
		require.NoError(t, err)
		assert.Nil(t, got3)

		got4, err := dc.GetDecision(t.Context(), "172.16.5.5")
		require.NoError(t, err)
		require.NotNil(t, got4)
		assert.Equal(t, captcha, *got4)
	})

	t.Run("buildIndex with only non-range decisions returns empty cidr index", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		wantBan := models.Decision{Value: new("1.2.3.4"), Type: new("ban"), Scope: new("Ip")}
		wantCaptcha := models.Decision{Value: new("5.6.7.8"), Type: new("captcha"), Scope: new("Ip")}
		dc.decisions.Set("1.2.3.4", wantBan)
		dc.decisions.Set("5.6.7.8", wantCaptcha)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "1.2.3.4")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, wantBan, *got)

		got2, err := dc.GetDecision(t.Context(), "9.9.9.9")
		require.NoError(t, err)
		assert.Nil(t, got2)
	})
}

func makeDecisions(tb testing.TB, ctx context.Context, count int, cidrRatio float64) *Cache {
	tb.Helper()
	dc, err := NewCache(config.Bouncer{ApiKey: "test-key", LAPIURL: "http://localhost:8080"}, nil, nil)
	require.NoError(tb, err)

	dc.syncComplete.Store(true)

	cidrCount := int(float64(count) * cidrRatio)
	for i := 0; i < count-cidrCount; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		dec := models.Decision{Value: new(ip), Type: new("ban"), Scope: new("Ip")}
		dc.decisions.Set(ip, dec)
	}

	for i := range cidrCount {
		cidr := fmt.Sprintf("172.%d.0.0/16", i%256)
		dec := models.Decision{Value: new(cidr), Type: new("ban"), Scope: new("Range")}
		dc.decisions.Set(cidr, dec)
	}

	dc.cidrs.Store(dc.buildIndex(ctx))
	return dc
}

func BenchmarkGetDecision_ExactIP_1k(b *testing.B) {
	dc := makeDecisions(b, b.Context(), 1000, 0)
	ctx := b.Context()
	ips := make([]string, 1000)
	for i := range ips {
		ips[i] = fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
	}
	for i := 0; b.Loop(); i++ {
		dc.GetDecision(ctx, ips[i%1000])
	}
}

func BenchmarkGetDecision_ExactIP_10k(b *testing.B) {
	dc := makeDecisions(b, b.Context(), 10000, 0)
	ctx := b.Context()
	ips := make([]string, 10000)
	for i := range ips {
		ips[i] = fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
	}
	for i := 0; b.Loop(); i++ {
		dc.GetDecision(ctx, ips[i%10000])
	}
}

func BenchmarkGetDecision_CIDR_1k(b *testing.B) {
	dc := makeDecisions(b, b.Context(), 1000, 0.5)
	ctx := b.Context()
	ips := make([]string, 256)
	for i := range ips {
		ips[i] = fmt.Sprintf("172.%d.5.5", i)
	}
	for i := 0; b.Loop(); i++ {
		dc.GetDecision(ctx, ips[i%256])
	}
}

func BenchmarkGetDecision_Mixed_10k(b *testing.B) {
	dc := makeDecisions(b, b.Context(), 10000, 0.3)
	ctx := b.Context()
	ips := make([]string, 10000)
	for i := range ips {
		ips[i] = fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
	}
	for i := 0; b.Loop(); i++ {
		dc.GetDecision(ctx, ips[i%10000])
	}
}

func TestDecisionIPType(t *testing.T) {
	tests := []struct {
		name     string
		decision models.Decision
		want     string
	}{
		{
			name:     "ipv4 exact",
			decision: models.Decision{Value: new("192.168.1.100")},
			want:     "ipv4",
		},
		{
			name:     "ipv6 exact",
			decision: models.Decision{Value: new("2001:db8::1")},
			want:     "ipv6",
		},
		{
			name:     "ipv4 mapped ipv6 exact unmaps to ipv4",
			decision: models.Decision{Value: new("::ffff:192.168.1.100")},
			want:     "ipv4",
		},
		{
			name:     "ipv4 cidr",
			decision: models.Decision{Value: new("10.0.0.0/8")},
			want:     "ipv4",
		},
		{
			name:     "ipv6 cidr",
			decision: models.Decision{Value: new("2001:db8::/32")},
			want:     "ipv6",
		},
		{
			name:     "nil value",
			decision: models.Decision{Value: nil},
			want:     "",
		},
		{
			name:     "invalid value",
			decision: models.Decision{Value: new("not-an-ip")},
			want:     "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, decisionIPType(tt.decision))
		})
	}
}

func TestDecisionRemediation(t *testing.T) {
	tests := []struct {
		name     string
		decision models.Decision
		want     string
	}{
		{
			name:     "ban lowercased",
			decision: models.Decision{Type: new("BAN")},
			want:     "ban",
		},
		{
			name:     "captcha lowercased",
			decision: models.Decision{Type: new("Captcha")},
			want:     "captcha",
		},
		{
			name:     "nil type",
			decision: models.Decision{Type: nil},
			want:     "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, decisionRemediation(tt.decision))
		})
	}
}

func TestCache_ActiveDecisionsByOriginRemediationIPType(t *testing.T) {
	t.Run("aggregates decisions in cache", func(t *testing.T) {
		dc := newCache(t)

		ban := models.Decision{
			Value:    new("192.168.1.100"),
			Type:     new("ban"),
			Origin:   new("cscli"),
			Scenario: new("crowdsecurity/test"),
		}
		captcha := models.Decision{
			Value:  new("2001:db8::1"),
			Type:   new("captcha"),
			Origin: new("CAPI"),
		}

		dc.decisions.Set(*ban.Value, ban)
		dc.decisions.Set("192.168.1.101", ban)
		dc.decisions.Set(*captcha.Value, captcha)

		assert.Equal(t, map[OriginRemediationIPType]int64{
			{Origin: "cscli", Remediation: "ban", IPType: "ipv4"}:    2,
			{Origin: "CAPI", Remediation: "captcha", IPType: "ipv6"}: 1,
		}, dc.GetOriginRemediationIPTypeCounts())
	})

	t.Run("removing decisions updates counts", func(t *testing.T) {
		dc := newCache(t)

		ban := models.Decision{
			Value:  new("192.168.1.100"),
			Type:   new("ban"),
			Origin: new("cscli"),
		}
		captcha := models.Decision{
			Value:  new("2001:db8::1"),
			Type:   new("captcha"),
			Origin: new("CAPI"),
		}

		dc.decisions.Set(*ban.Value, ban)
		dc.decisions.Set(*captcha.Value, captcha)
		dc.decisions.Delete(*ban.Value)

		assert.Equal(t, map[OriginRemediationIPType]int64{
			{Origin: "CAPI", Remediation: "captcha", IPType: "ipv6"}: 1,
		}, dc.GetOriginRemediationIPTypeCounts())
	})

	t.Run("lists origin includes scenario", func(t *testing.T) {
		dc := newCache(t)

		list := models.Decision{
			Value:    new("10.0.0.0/8"),
			Type:     new("ban"),
			Origin:   new("lists"),
			Scenario: new("blocklist-name"),
		}

		dc.decisions.Set(*list.Value, list)

		assert.Equal(t, map[OriginRemediationIPType]int64{
			{Origin: "lists:blocklist-name", Remediation: "ban", IPType: "ipv4"}: 1,
		}, dc.GetOriginRemediationIPTypeCounts())
	})

	t.Run("skips decisions without valid ip type", func(t *testing.T) {
		dc := newCache(t)

		invalid := models.Decision{
			Value:  new("not-an-ip"),
			Type:   new("ban"),
			Origin: new("cscli"),
		}
		ban := models.Decision{
			Value:  new("192.168.1.100"),
			Type:   new("ban"),
			Origin: new("cscli"),
		}

		dc.decisions.Set(*invalid.Value, invalid)
		dc.decisions.Set(*ban.Value, ban)

		assert.Equal(t, map[OriginRemediationIPType]int64{
			{Origin: "cscli", Remediation: "ban", IPType: "ipv4"}: 1,
		}, dc.GetOriginRemediationIPTypeCounts())
	})

	t.Run("cidr range decisions", func(t *testing.T) {
		dc := newCache(t)

		ipv4Range := models.Decision{
			Value:  new("10.0.0.0/8"),
			Type:   new("ban"),
			Origin: new("cscli"),
			Scope:  new("Range"),
		}
		ipv6Range := models.Decision{
			Value:  new("2001:db8::/32"),
			Type:   new("ban"),
			Origin: new("CAPI"),
			Scope:  new("Range"),
		}

		dc.decisions.Set(*ipv4Range.Value, ipv4Range)
		dc.decisions.Set(*ipv6Range.Value, ipv6Range)

		assert.Equal(t, map[OriginRemediationIPType]int64{
			{Origin: "cscli", Remediation: "ban", IPType: "ipv4"}: 1,
			{Origin: "CAPI", Remediation: "ban", IPType: "ipv6"}:  1,
		}, dc.GetOriginRemediationIPTypeCounts())
	})

	t.Run("overwrite with same value does not double count", func(t *testing.T) {
		dc := newCache(t)

		ban := models.Decision{
			Value:  new("192.168.1.100"),
			Type:   new("ban"),
			Origin: new("cscli"),
		}
		captcha := models.Decision{
			Value:  new("192.168.1.100"),
			Type:   new("captcha"),
			Origin: new("CAPI"),
		}

		dc.decisions.Set(*ban.Value, ban)
		dc.decisions.Set(*captcha.Value, captcha)

		assert.Equal(t, map[OriginRemediationIPType]int64{
			{Origin: "CAPI", Remediation: "captcha", IPType: "ipv4"}: 1,
		}, dc.GetOriginRemediationIPTypeCounts())
	})

	t.Run("nil origin defaults to crowdsec", func(t *testing.T) {
		dc := newCache(t)

		ban := models.Decision{
			Value: new("192.168.1.100"),
			Type:  new("ban"),
		}

		dc.decisions.Set(*ban.Value, ban)

		assert.Equal(t, map[OriginRemediationIPType]int64{
			{Origin: "crowdsec", Remediation: "ban", IPType: "ipv4"}: 1,
		}, dc.GetOriginRemediationIPTypeCounts())
	})

	t.Run("nil type uses empty remediation", func(t *testing.T) {
		dc := newCache(t)

		ban := models.Decision{
			Value:  new("192.168.1.100"),
			Origin: new("cscli"),
		}

		dc.decisions.Set(*ban.Value, ban)

		assert.Equal(t, map[OriginRemediationIPType]int64{
			{Origin: "cscli", Remediation: "", IPType: "ipv4"}: 1,
		}, dc.GetOriginRemediationIPTypeCounts())
	})

	t.Run("reconcile sets metrics from cache", func(t *testing.T) {
		dc, metricsService := newCacheWithMetrics(t)

		ban := models.Decision{
			Value:  new("192.168.1.100"),
			Type:   new("ban"),
			Origin: new("cscli"),
		}
		dc.decisions.Set(*ban.Value, ban)

		dc.reconcileActiveDecisionMetrics()

		assert.Equal(t, map[string]crowdsec.Metric{
			"active_decisions:cscli:ipv4": {
				Name:   "active_decisions",
				Unit:   "ip",
				Value:  1,
				Labels: map[string]string{"origin": "cscli", "ip_type": "ipv4"},
			},
		}, metricsService.GetSnapshot())
	})

	t.Run("reconcile removes stale metrics", func(t *testing.T) {
		dc, metricsService := newCacheWithMetrics(t)

		metricsService.Set("active_decisions:cscli:ban:ipv4", "active_decisions", "ip", 1, map[string]string{"origin": "cscli", "remediation": "ban", "ip_type": "ipv4"})
		metricsService.Set("active_decisions:CAPI:captcha:ipv6", "active_decisions", "ip", 1, map[string]string{"origin": "CAPI", "remediation": "captcha", "ip_type": "ipv6"})

		ban := models.Decision{
			Value:  new("192.168.1.100"),
			Type:   new("ban"),
			Origin: new("cscli"),
		}
		dc.decisions.Set(*ban.Value, ban)

		dc.reconcileActiveDecisionMetrics()

		assert.Equal(t, map[string]crowdsec.Metric{
			"active_decisions:cscli:ipv4": {
				Name:   "active_decisions",
				Unit:   "ip",
				Value:  1,
				Labels: map[string]string{"origin": "cscli", "ip_type": "ipv4"},
			},
		}, metricsService.GetSnapshot())
	})
}

func TestCache_Sync(t *testing.T) {
	t.Run("recovers after EOF and stalled responses", func(t *testing.T) {
		const decision = `{"duration":"1h","origin":"cscli","scenario":"test/stale-reconnect","scope":"Ip","type":"ban","value":"192.0.2.1"}`

		var requests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch requests.Add(1) {
			case 1:
				w.Header().Set("Connection", "close")
				fmt.Fprintf(w, `{"deleted":null,"new":[%s]}`, decision)
			case 2:
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					return
				}
				_ = conn.Close()
			case 3, 4:
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			default:
				fmt.Fprintf(w, `{"deleted":[%s],"new":null}`, decision)
			}
		}))

		t.Cleanup(srv.Close)

		rec, err := recorder.New(prometheus.NewRegistry())
		require.NoError(t, err)
		m := rec.GetMetrics()
		dc, err := NewCache(config.Bouncer{
			ApiKey:         "test-key",
			LAPIURL:        srv.URL,
			TickerInterval: "50ms",
			HTTPTimeout:    time.Second,
			SyncTimeout:    1100 * time.Millisecond,
		}, nil, rec)
		require.NoError(t, err)

		go dc.Sync(t.Context())

		require.Eventually(t, func() bool {
			return dc.Size() == 1
		}, 2*time.Second, 10*time.Millisecond)
		require.Eventually(t, func() bool {
			return testutil.ToFloat64(m.LAPIStreamConnected) == 1
		}, 2*time.Second, 10*time.Millisecond)
		require.Eventually(t, func() bool {
			return testutil.ToFloat64(m.LAPIStreamConnected) == 0
		}, 4*time.Second, 20*time.Millisecond)
		require.Eventually(t, func() bool {
			return dc.Size() == 0
		}, 4*time.Second, 20*time.Millisecond)
		require.Eventually(t, func() bool {
			return testutil.ToFloat64(m.LAPIStreamConnected) == 1
		}, 2*time.Second, 10*time.Millisecond)
		assert.GreaterOrEqual(t, requests.Load(), int32(5))
	})
}
