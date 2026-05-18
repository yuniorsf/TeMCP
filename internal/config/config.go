// Package config loads and validates server configuration from files + env vars.
// Secrets are NEVER hardcoded; all sensitive fields must come from env or Vault.
package config

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/viper"
)

// Config is the top-level, validated server configuration.
type Config struct {
	Server  ServerConfig  `mapstructure:"server"`
	Auth    AuthConfig    `mapstructure:"auth"`
	Audit   AuditConfig   `mapstructure:"audit"`
	Policy  PolicyConfig  `mapstructure:"policy"`
	TFExec  TFExecConfig  `mapstructure:"tfexec"`
	Metrics MetricsConfig `mapstructure:"metrics"`
}

type ServerConfig struct {
	// Mode: "stdio" | "https"
	Mode           string        `mapstructure:"mode"`
	ListenAddr     string        `mapstructure:"listen_addr"`
	TLSCertFile    string        `mapstructure:"tls_cert_file"`
	TLSKeyFile     string        `mapstructure:"tls_key_file"`
	TLSCAFile      string        `mapstructure:"tls_ca_file"`
	ReadTimeout    time.Duration `mapstructure:"read_timeout"`
	WriteTimeout   time.Duration `mapstructure:"write_timeout"`
	// InsecureLocal disables auth for stdio mode only.
	// Must be explicitly set; never defaults to true.
	InsecureLocal bool `mapstructure:"insecure_local"`
}

type AuthConfig struct {
	OAuthIssuer      string   `mapstructure:"oauth_issuer"`
	OAuthAudience    string   `mapstructure:"oauth_audience"`
	OAuthClientID    string   `mapstructure:"oauth_client_id"`
	OAuthClientSecret string  `mapstructure:"oauth_client_secret"` // loaded from env TEMCP_AUTH_CLIENT_SECRET
	IntrospectURL    string   `mapstructure:"introspect_url"`
	JWKSURL          string   `mapstructure:"jwks_url"`
	AllowedScopes    []string `mapstructure:"allowed_scopes"`
	TokenExpiry      time.Duration `mapstructure:"token_expiry"`
}

type AuditConfig struct {
	// FilePath is the append-only audit log path. Must be writable.
	FilePath string `mapstructure:"file_path"`
	// ChecksumFile stores running SHA-256 chain for tamper evidence.
	ChecksumFile string `mapstructure:"checksum_file"`
	// SyslogEnabled routes audit events to syslog in addition to file.
	SyslogEnabled bool `mapstructure:"syslog_enabled"`
}

type PolicyConfig struct {
	// OPABundlePath is the directory containing .rego policy files.
	OPABundlePath string `mapstructure:"opa_bundle_path"`
	// EnforcementMode: "enforce" (fail on violation) | "warn" (log only)
	EnforcementMode string `mapstructure:"enforcement_mode"`
}

type TFExecConfig struct {
	// BinaryPath overrides terraform binary location.
	BinaryPath string `mapstructure:"binary_path"`
	// WorkspaceAllowlist restricts which workspace names are permitted.
	WorkspaceAllowlist []string `mapstructure:"workspace_allowlist"`
	// VarFileAllowlist restricts which var-file paths are permitted (prefix match).
	VarFileAllowlist []string `mapstructure:"var_file_allowlist"`
	// ExecTimeout caps how long a terraform command may run.
	ExecTimeout time.Duration `mapstructure:"exec_timeout"`
}

type MetricsConfig struct {
	Enabled     bool   `mapstructure:"enabled"`
	ListenAddr  string `mapstructure:"listen_addr"`
}

// Load reads config from path, then overlays environment variables prefixed TEMCP_.
func Load(path string) (*Config, error) {
	v := viper.New()
	v.SetConfigFile(path)

	// Secure defaults – every insecure option must be explicitly opted in.
	setDefaults(v)

	// TEMCP_SERVER_MODE → server.mode
	v.SetEnvPrefix("TEMCP")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()

	if err := v.ReadInConfig(); err != nil {
		return nil, fmt.Errorf("config: read %q: %w", path, err)
	}

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("config: unmarshal: %w", err)
	}

	// Overlay secrets from environment (never from config file).
	if s := os.Getenv("TEMCP_AUTH_CLIENT_SECRET"); s != "" {
		cfg.Auth.OAuthClientSecret = s
	}

	if err := validate(&cfg); err != nil {
		return nil, fmt.Errorf("config: validation: %w", err)
	}

	return &cfg, nil
}

func setDefaults(v *viper.Viper) {
	v.SetDefault("server.mode", "stdio")
	v.SetDefault("server.listen_addr", "127.0.0.1:8443")
	v.SetDefault("server.read_timeout", "30s")
	v.SetDefault("server.write_timeout", "60s")
	v.SetDefault("server.insecure_local", false)      // secure by default
	v.SetDefault("auth.token_expiry", "1h")
	v.SetDefault("audit.file_path", "/var/log/temcp/audit.jsonl")
	v.SetDefault("audit.checksum_file", "/var/log/temcp/audit.sha256")
	v.SetDefault("policy.enforcement_mode", "enforce") // fail-safe default
	v.SetDefault("tfexec.exec_timeout", "10m")
	v.SetDefault("metrics.enabled", true)
	v.SetDefault("metrics.listen_addr", "127.0.0.1:9090")
}

func validate(cfg *Config) error {
	if cfg.Server.Mode == "https" {
		if cfg.Server.TLSCertFile == "" || cfg.Server.TLSKeyFile == "" || cfg.Server.TLSCAFile == "" {
			return fmt.Errorf("HTTPS mode requires tls_cert_file, tls_key_file, and tls_ca_file")
		}
	}
	if cfg.Server.Mode == "https" && cfg.Auth.OAuthIssuer == "" {
		return fmt.Errorf("HTTPS mode requires auth.oauth_issuer")
	}
	if cfg.Policy.EnforcementMode != "enforce" && cfg.Policy.EnforcementMode != "warn" {
		return fmt.Errorf("policy.enforcement_mode must be 'enforce' or 'warn'")
	}
	return nil
}

// TLS construction is handled by internal/adapters/auth.BuildMTLSConfig.
