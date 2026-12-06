package config

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/viper"
)

type Config struct {
	Server          Server     `yaml:"server" json:"server"`
	Bouncer         Bouncer    `yaml:"bouncer" json:"bouncer"`
	WAF             WAF        `yaml:"waf" json:"waf"`
	Captcha         Captcha    `yaml:"captcha" json:"captcha"`
	Webhook         Webhook    `yaml:"webhook" json:"webhook"`
	Prometheus      Prometheus `yaml:"prometheus" json:"prometheus"`
	TrustedProxies  []string   `yaml:"trustedProxies" json:"trustedProxies"`
	TrustedIPHeader string     `yaml:"trustedIPHeader" json:"trustedIPHeader"`
	ExemptIPs       []string   `yaml:"exemptIPs" json:"exemptIPs"`
	Templates       Templates  `yaml:"templates" json:"templates"`
	HTTP            HTTP       `yaml:"http" json:"http"`
}

type HTTP struct {
	MaxIdleConns        int           `yaml:"maxIdleConns" json:"maxIdleConns"`
	MaxIdleConnsPerHost int           `yaml:"maxIdleConnsPerHost" json:"maxIdleConnsPerHost"`
	IdleConnTimeout     time.Duration `yaml:"idleConnTimeout" json:"idleConnTimeout"`
	TLSHandshakeTimeout time.Duration `yaml:"tlsHandshakeTimeout" json:"tlsHandshakeTimeout"`
}

func (h HTTP) NewClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConns = h.MaxIdleConns
	transport.MaxIdleConnsPerHost = h.MaxIdleConnsPerHost
	transport.IdleConnTimeout = h.IdleConnTimeout
	transport.TLSHandshakeTimeout = h.TLSHandshakeTimeout
	return &http.Client{Transport: transport}
}

type Server struct {
	GRPCPort int    `yaml:"grpcPort" json:"grpcPort"`
	HTTPPort int    `yaml:"httpPort" json:"httpPort"`
	LogLevel string `yaml:"logLevel" json:"logLevel"`

	HTTPReadTimeout    time.Duration `yaml:"httpReadTimeout" json:"httpReadTimeout"`
	HTTPWriteTimeout   time.Duration `yaml:"httpWriteTimeout" json:"httpWriteTimeout"`
	HTTPIdleTimeout    time.Duration `yaml:"httpIdleTimeout" json:"httpIdleTimeout"`
	HTTPMaxHeaderBytes int           `yaml:"httpMaxHeaderBytes" json:"httpMaxHeaderBytes"`

	RateLimitRequestsPerSecond float64       `yaml:"rateLimitRequestsPerSecond" json:"rateLimitRequestsPerSecond"`
	RateLimitBurst             int           `yaml:"rateLimitBurst" json:"rateLimitBurst"`
	RateLimitTTL               time.Duration `yaml:"rateLimitTTL" json:"rateLimitTTL"`
	RateLimitCleanupInterval   time.Duration `yaml:"rateLimitCleanupInterval" json:"rateLimitCleanupInterval"`
}

type Captcha struct {
	Enabled   bool   `yaml:"enabled" json:"enabled"`
	Provider  string `yaml:"provider" json:"provider"`
	SiteKey   string `yaml:"siteKey" json:"siteKey"`
	SecretKey string `yaml:"secretKey" json:"secretKey"`
	// ServerURL is the base URL of a self-hosted CAPTCHA provider's instance
	// (e.g. a Cap Standalone deployment). Only required for providers that
	// aren't a fixed public host, unlike reCAPTCHA/Turnstile.
	ServerURL         string        `yaml:"serverURL" json:"serverURL"`
	SigningKey        string        `yaml:"signingKey" json:"signingKey"`
	CallbackURL       string        `yaml:"callbackURL" json:"callbackURL"`
	CookieDomain      string        `yaml:"cookieDomain" json:"cookieDomain"`
	CookieName        string        `yaml:"cookieName" json:"cookieName"`
	SecureCookie      bool          `yaml:"secureCookie" json:"secureCookie"`
	Timeout           time.Duration `yaml:"timeout" json:"timeout"`
	ChallengeDuration time.Duration `yaml:"challengeDuration" json:"challengeDuration"`
	SessionDuration   time.Duration `yaml:"sessionDuration" json:"sessionDuration"`
	// DisableChallengeReplayProtection disables the in-memory check that prevents a challenge
	// token from being used more than once. By default, challenge tokens are single-use:
	// the bouncer stores each issued challenge token in memory and deletes it on first use.
	//
	// This works correctly for single-pod deployments but can break under multi
	// pod environment or restarts because it is stored in-memory.
	// Enabling this option removes the single-use check, relying solely on the challenge
	// token's JWT signature, IP binding, and expiry for protection. Set ChallengeDuration
	// to the shortest acceptable value when this is enabled.
	DisableChallengeReplayProtection bool `yaml:"disableChallengeReplayProtection" json:"disableChallengeReplayProtection"`
}

type BouncerTLS struct {
	Enabled            bool   `yaml:"enabled" json:"enabled"`
	CertPath           string `yaml:"certPath" json:"certPath"`
	KeyPath            string `yaml:"keyPath" json:"keyPath"`
	CAPath             string `yaml:"caPath" json:"caPath"`
	InsecureSkipVerify bool   `yaml:"insecureSkipVerify" json:"insecureSkipVerify"`
}

type Bouncer struct {
	Enabled         bool          `yaml:"enabled" json:"enabled"`
	Name            string        `yaml:"name" json:"name"`
	Metrics         bool          `yaml:"metrics" json:"metrics"`
	TickerInterval  string        `yaml:"tickerInterval" json:"tickerInterval"`
	HTTPTimeout     time.Duration `yaml:"httpTimeout" json:"httpTimeout"`
	SyncTimeout     time.Duration `yaml:"syncTimeout" json:"syncTimeout"`
	MetricsInterval time.Duration `yaml:"metricsInterval" json:"metricsInterval"`
	ApiKey          string        `yaml:"apiKey" json:"apiKey"`
	LAPIURL         string        `yaml:"lapiUrl" json:"lapiUrl"`
	BanStatusCode   int           `yaml:"banStatusCode" json:"banStatusCode"`
	TLS             BouncerTLS    `yaml:"tls" json:"tls"`
}

func (b Bouncer) ValidateAuth() error {
	if b.ApiKey != "" && b.TLS.Enabled {
		return errors.New("cannot use both API key and certificate auth")
	}
	if b.ApiKey == "" && !b.TLS.Enabled {
		return errors.New("api key or certificate auth required")
	}
	if b.TLS.Enabled && (b.TLS.CertPath == "" || b.TLS.KeyPath == "") {
		return errors.New("certificate auth requires both certPath and keyPath")
	}
	return nil
}

type WAF struct {
	Enabled     bool          `yaml:"enabled" json:"enabled"`
	AppSecURL   string        `yaml:"appSecURL" json:"appSecURL"`
	ApiKey      string        `yaml:"apiKey" json:"apiKey"`
	HTTPTimeout time.Duration `yaml:"httpTimeout" json:"httpTimeout"`
	// FailOpen allows requests to proceed when AppSec inspection returns an
	// error (transport error or AppSec error action), instead of failing
	// closed. IP-based LAPI decisions are still enforced.
	FailOpen bool       `yaml:"failOpen" json:"failOpen"`
	Routes   []WAFRoute `yaml:"routes" json:"routes"`
}

type WAFRoute struct {
	Hosts []string `yaml:"hosts" json:"hosts"`
	Path  string   `yaml:"path" json:"path"`
	// Port overrides the port of the top-level appSecURL for this route.
	// CrowdSec AppSec acquisitions each bind their own listen_addr, so
	// routing to a distinct AppSec instance requires a distinct port.
	Port int `yaml:"port" json:"port"`
}

func (w WAF) Validate() error {
	if !w.Enabled {
		return nil
	}
	if w.AppSecURL == "" {
		return errors.New("appSecURL required")
	}

	seen := make(map[string]struct{}, len(w.Routes))
	for _, route := range w.Routes {
		if len(route.Hosts) == 0 {
			return errors.New("route requires at least one host")
		}
		if route.Port < 0 || route.Port > 65535 {
			return fmt.Errorf("route port %d out of range", route.Port)
		}
		for _, host := range route.Hosts {
			key := strings.ToLower(host)
			if _, ok := seen[key]; ok {
				return fmt.Errorf("duplicate route host %q", host)
			}
			seen[key] = struct{}{}
		}
	}
	return nil
}

type Webhook struct {
	Subscriptions []Subscription `yaml:"subscriptions" json:"subscriptions"`
	SigningKey    string         `yaml:"signingKey" json:"signingKey"`
	Timeout       time.Duration  `yaml:"timeout" json:"timeout"`
	BufferSize    int            `yaml:"bufferSize" json:"bufferSize"`
}

type Subscription struct {
	URL    string   `yaml:"url" json:"url"`
	Events []string `yaml:"events" json:"events"`
}

type Prometheus struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	Port    int  `yaml:"port" json:"port"`
}

type Templates struct {
	DeniedTemplatePath     string `yaml:"deniedTemplatePath" json:"deniedTemplatePath"`
	DeniedTemplateHeaders  string `yaml:"deniedTemplateHeaders" json:"deniedTemplateHeaders"`
	ShowDeniedPage         bool   `yaml:"showDeniedPage" json:"showDeniedPage"`
	CaptchaTemplatePath    string `yaml:"captchaTemplatePath" json:"captchaTemplatePath"`
	CaptchaTemplateHeaders string `yaml:"captchaTemplateHeaders" json:"captchaTemplateHeaders"`
}

func New(v *viper.Viper) (Config, error) {
	c := Config{}
	if v == nil {
		return c, errors.New("viper not initialized")
	}

	if v.ConfigFileUsed() != "" {
		err := v.ReadInConfig()
		if err != nil {
			return c, err
		}
	}
	err := v.Unmarshal(&c)
	return c, err
}

// GetViper creates a viper instance containing default values
func GetViper(cfgFile string) *viper.Viper {
	v := viper.New()

	if cfgFile != "" {
		v.SetConfigFile(cfgFile)
	}

	v.SetEnvPrefix("ENVOY_BOUNCER")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_", "-", ""))
	v.AutomaticEnv()

	v.SetDefault("trustedProxies", []string{})
	v.SetDefault("trustedIPHeader", "")
	v.SetDefault("exemptIPs", []string{})

	v.SetDefault("server.grpcPort", 8080)
	v.SetDefault("server.httpPort", 8081)
	v.SetDefault("server.logLevel", "info")
	v.SetDefault("server.httpReadTimeout", "5s")
	v.SetDefault("server.httpWriteTimeout", "10s")
	v.SetDefault("server.httpIdleTimeout", "120s")
	v.SetDefault("server.httpMaxHeaderBytes", 1<<20)
	v.SetDefault("server.rateLimitRequestsPerSecond", 10.0)
	v.SetDefault("server.rateLimitBurst", 20)
	v.SetDefault("server.rateLimitTTL", "5m")
	v.SetDefault("server.rateLimitCleanupInterval", "1m")

	v.SetDefault("bouncer.apiKey", "")
	v.SetDefault("bouncer.lapiURL", "")
	v.SetDefault("bouncer.enabled", true)
	v.SetDefault("bouncer.name", "envoy-proxy-crowdsec-bouncer")
	v.SetDefault("bouncer.metrics", false)
	v.SetDefault("bouncer.tickerInterval", "10s")
	v.SetDefault("bouncer.httpTimeout", "20s")
	v.SetDefault("bouncer.syncTimeout", "40s")
	v.SetDefault("bouncer.metricsInterval", "15m")
	v.SetDefault("bouncer.banStatusCode", 403)
	v.SetDefault("bouncer.tls.enabled", false)
	v.SetDefault("bouncer.tls.certPath", "")
	v.SetDefault("bouncer.tls.keyPath", "")
	v.SetDefault("bouncer.tls.caPath", "")
	v.SetDefault("bouncer.tls.insecureSkipVerify", false)

	v.SetDefault("waf.enabled", false)
	v.SetDefault("waf.apiKey", "")
	v.SetDefault("waf.appSecURL", "")
	v.SetDefault("waf.httpTimeout", "5s")
	v.SetDefault("waf.failOpen", false)
	v.SetDefault("waf.routes", nil)

	v.SetDefault("captcha.enabled", false)
	v.SetDefault("captcha.provider", "")
	v.SetDefault("captcha.siteKey", "")
	v.SetDefault("captcha.secretKey", "")
	v.SetDefault("captcha.serverURL", "")
	v.SetDefault("captcha.signingKey", "")
	v.SetDefault("captcha.callbackURL", "")
	v.SetDefault("captcha.cookieDomain", "")
	v.SetDefault("captcha.cookieName", "session")
	v.SetDefault("captcha.secureCookie", true)
	v.SetDefault("captcha.timeout", "10s")
	v.SetDefault("captcha.challengeDuration", "5m")
	v.SetDefault("captcha.sessionDuration", "15m")
	v.SetDefault("captcha.disableChallengeReplayProtection", false)

	v.SetDefault("prometheus.enabled", false)
	v.SetDefault("prometheus.port", 9090)

	v.SetDefault("webhook.subscriptions", nil)
	v.SetDefault("webhook.signingKey", "")
	v.SetDefault("webhook.timeout", "5s")
	v.SetDefault("webhook.bufferSize", 100)

	v.SetDefault("templates.deniedTemplatePath", "")
	v.SetDefault("templates.deniedTemplateHeaders", "text/html; charset=utf-8")
	v.SetDefault("templates.showDeniedPage", true)
	v.SetDefault("templates.captchaTemplatePath", "")
	v.SetDefault("templates.captchaTemplateHeaders", "text/html; charset=utf-8")

	v.SetDefault("http.maxIdleConns", 1000)
	v.SetDefault("http.maxIdleConnsPerHost", 100)
	v.SetDefault("http.idleConnTimeout", "90s")
	v.SetDefault("http.tlsHandshakeTimeout", "10s")

	return v
}
