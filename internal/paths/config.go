package paths

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	yaml "github.com/bgeesaman/cagey/internal/yamlmini"
)

type ApprovalConfig struct {
	TimeoutSeconds int `yaml:"timeout_seconds" json:"timeout_seconds"`
}

type LoggingConfig struct {
	MaxBodyBytes          int      `yaml:"max_body_bytes" json:"max_body_bytes"`
	MaxFileWritePreviewKB int      `yaml:"max_file_write_preview_kb" json:"max_file_write_preview_kb"`
	RetentionDays         int      `yaml:"retention_days" json:"retention_days"`
	RedactHeaders         []string `yaml:"redact_headers" json:"redact_headers"`
	SecretFilenameGlobs   []string `yaml:"secret_filename_globs" json:"secret_filename_globs"`
}

type Config struct {
	Port           int            `yaml:"port,omitempty" json:"port,omitempty"`
	Address        string         `yaml:"address" json:"address"`
	DefaultMode    string         `yaml:"default_mode" json:"default_mode"`
	Approval       ApprovalConfig `yaml:"approval" json:"approval"`
	Logging        LoggingConfig  `yaml:"logging" json:"logging"`
	UpstreamCAFile string         `yaml:"upstream_ca_file,omitempty" json:"upstream_ca_file,omitempty"`
}

func DefaultConfig() Config {
	return Config{
		Port:        11111,
		Address:     "127.0.0.1:11111",
		DefaultMode: "fail-fast",
		Approval: ApprovalConfig{
			TimeoutSeconds: 25,
		},
		Logging: LoggingConfig{
			MaxBodyBytes:          262144,
			MaxFileWritePreviewKB: 0,
			RetentionDays:         7,
			RedactHeaders: []string{
				"Authorization",
				"Proxy-Authorization",
				"Cookie",
				"Set-Cookie",
				"X-Api-Key",
				"X-Goog-Api-Key",
				"X-Amz-Security-Token",
			},
			SecretFilenameGlobs: []string{
				".env",
				".env.*",
				"*secret*",
				"*key*",
				"*.pem",
				"*.p12",
				"*credentials*",
			},
		},
	}
}

func (c *Config) Normalize() {
	def := DefaultConfig()
	c.Address = strings.TrimSpace(c.Address)
	if c.Address == "" {
		if c.Port > 0 {
			c.Address = fmt.Sprintf("127.0.0.1:%d", c.Port)
		} else {
			c.Address = def.Address
			c.Port = def.Port
		}
	} else if _, portStr, err := net.SplitHostPort(c.Address); err == nil {
		if p, pErr := strconv.Atoi(portStr); pErr == nil && p >= 0 {
			c.Port = p
		}
	}
	if strings.TrimSpace(c.DefaultMode) == "" {
		c.DefaultMode = def.DefaultMode
	}
	if c.Approval.TimeoutSeconds <= 0 {
		c.Approval.TimeoutSeconds = def.Approval.TimeoutSeconds
	}
	if c.Logging.MaxBodyBytes <= 0 {
		c.Logging.MaxBodyBytes = def.Logging.MaxBodyBytes
	}
	if c.Logging.MaxFileWritePreviewKB < 0 {
		c.Logging.MaxFileWritePreviewKB = 0
	}
	if c.Logging.MaxFileWritePreviewKB > 256 {
		c.Logging.MaxFileWritePreviewKB = 256
	}
	if c.Logging.RetentionDays <= 0 {
		c.Logging.RetentionDays = def.Logging.RetentionDays
	}
	if len(c.Logging.RedactHeaders) == 0 {
		c.Logging.RedactHeaders = def.Logging.RedactHeaders
	}
	if len(c.Logging.SecretFilenameGlobs) == 0 {
		c.Logging.SecretFilenameGlobs = def.Logging.SecretFilenameGlobs
	}
	if envCA := strings.TrimSpace(os.Getenv("CAGEY_UPSTREAM_CA_FILE")); envCA != "" && c.UpstreamCAFile == "" {
		c.UpstreamCAFile = envCA
	}
}

const defaultConfigYAML = `port: 11111
address: "127.0.0.1:11111"
default_mode: "fail-fast"            # fail-fast | interactive-popup | lockdown (permissive-audit is GUI-only)

approval:
  timeout_seconds: 25

logging:
  max_body_bytes: 262144             # 256 KB cap for HTTP text/JSON/XML/form bodies
  max_file_write_preview_kb: 0       # 0 = metadata-only (path, size_bytes, sha256) by default
  retention_days: 7
  redact_headers:
    - Authorization
    - Proxy-Authorization
    - Cookie
    - Set-Cookie
    - X-Api-Key
    - X-Goog-Api-Key
    - X-Amz-Security-Token
  secret_filename_globs:
    - ".env"
    - ".env.*"
    - "*secret*"
    - "*key*"
    - "*.pem"
    - "*.p12"
    - "*credentials*"
`

// EnsureConfigFile writes the default config.yaml (0600) if it does not exist.
func (l *Layout) EnsureConfigFile() error {
	if _, err := os.Stat(l.ConfigPath); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat config %s: %w", l.ConfigPath, err)
	}
	return WritePrivateFile(l.ConfigPath, []byte(defaultConfigYAML))
}

// LoadConfig loads config.yaml from path (or returns DefaultConfig if path doesn't exist).
func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			cfg.Normalize()
			return cfg, nil
		}
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}
	var parsed Config
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}
	parsed.Normalize()
	return parsed, nil
}
