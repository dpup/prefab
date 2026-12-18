package prefab

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ConfigMustString returns the string value for the given key.
// It panics if the key doesn't exist or the value is empty.
//
// Example:
//
//	apiKey := prefab.ConfigMustString("myapp.apiKey", "Set PF__MYAPP__API_KEY environment variable")
func ConfigMustString(key, helpMsg string) string {
	if !Config.Exists(key) {
		panic(fmt.Sprintf("required config '%s' not set: %s", key, helpMsg))
	}
	value := Config.String(key)
	if value == "" {
		panic(fmt.Sprintf("required config '%s' is empty: %s", key, helpMsg))
	}
	return value
}

// ConfigMustInt returns the int value for the given key with range validation.
// It panics if the key doesn't exist or the value is outside the given range.
//
// Example:
//
//	port := prefab.ConfigMustInt("server.port", 1, 65535)
func ConfigMustInt(key string, minVal, maxVal int) int {
	if !Config.Exists(key) {
		panic(fmt.Sprintf("required config '%s' not set (expected %d-%d)", key, minVal, maxVal))
	}
	value := Config.Int(key)
	if err := ValidateIntRange(value, minVal, maxVal); err != nil {
		panic(fmt.Sprintf("config '%s': %v", key, err))
	}
	return value
}

// ConfigMustDurationRange returns the duration value for the given key with range validation.
// It panics if the key doesn't exist or the value is outside the given range.
//
// Example:
//
//	timeout := prefab.ConfigMustDurationRange("myapp.timeout", time.Second, time.Minute)
func ConfigMustDurationRange(key string, minVal, maxVal time.Duration) time.Duration {
	if !Config.Exists(key) {
		panic(fmt.Sprintf("required config '%s' not set (expected %s-%s)", key, minVal, maxVal))
	}
	value := Config.Duration(key)
	if err := ValidateDurationRange(value, minVal, maxVal); err != nil {
		panic(fmt.Sprintf("config '%s': %v", key, err))
	}
	return value
}

// ValidateIntRange validates that a value is within the given range (inclusive).
func ValidateIntRange(value, minVal, maxVal int) error {
	if value < minVal || value > maxVal {
		return fmt.Errorf("must be between %d and %d, got: %d", minVal, maxVal, value)
	}
	return nil
}

// ValidateDurationRange validates that a duration is within the given range (inclusive).
func ValidateDurationRange(value, minVal, maxVal time.Duration) error {
	if value < minVal || value > maxVal {
		return fmt.Errorf("must be between %s and %s, got: %s", minVal, maxVal, value)
	}
	return nil
}

// ValidatePort validates that a port number is valid (1-65535).
func ValidatePort(port int) error {
	return ValidateIntRange(port, 1, 65535)
}

// ValidatePositiveInt validates that an integer is positive (> 0).
func ValidatePositiveInt(value int) error {
	if value <= 0 {
		return fmt.Errorf("must be positive, got: %d", value)
	}
	return nil
}

// ValidatePositiveDuration validates that a duration is positive (> 0).
func ValidatePositiveDuration(value time.Duration) error {
	if value <= 0 {
		return fmt.Errorf("must be positive, got: %s", value)
	}
	return nil
}

// ValidateNonNegativeDuration validates that a duration is non-negative (>= 0).
func ValidateNonNegativeDuration(value time.Duration) error {
	if value < 0 {
		return fmt.Errorf("must be non-negative, got: %s", value)
	}
	return nil
}

// ValidateURL validates that a string is a valid URL.
func ValidateURL(urlStr string) error {
	if urlStr == "" {
		return errors.New("URL cannot be empty")
	}
	parsed, err := url.Parse(urlStr)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if parsed.Scheme == "" {
		return errors.New("URL must have a scheme (http:// or https://)")
	}
	if parsed.Host == "" {
		return errors.New("URL must have a host")
	}
	return nil
}

// ValidateNonEmpty validates that a string is not empty.
func ValidateNonEmpty(value string) error {
	if value == "" {
		return errors.New("cannot be empty")
	}
	return nil
}

// ValidationError represents a configuration validation error.
type ValidationError struct {
	Key     string
	Message string
}

func (e ValidationError) Error() string {
	return fmt.Sprintf("%s: %s", e.Key, e.Message)
}

// ValidateConfig performs comprehensive validation of critical configuration values.
// Returns all validation errors found, or nil if configuration is valid.
//
// This should be called early in server initialization to fail fast on misconfigurations.
func ValidateConfig() []ValidationError {
	var errors []ValidationError

	// Validate server.port if set
	if Config.Exists("server.port") {
		port := Config.Int("server.port")
		if err := ValidatePort(port); err != nil {
			errors = append(errors, ValidationError{
				Key:     "server.port",
				Message: err.Error(),
			})
		}
	}

	// Validate server.host is not empty if set
	if Config.Exists("server.host") {
		host := Config.String("server.host")
		if err := ValidateNonEmpty(host); err != nil {
			errors = append(errors, ValidationError{
				Key:     "server.host",
				Message: err.Error(),
			})
		}
	}

	// Validate server.maxMsgSizeBytes if set
	if Config.Exists("server.maxMsgSizeBytes") {
		size := Config.Int("server.maxMsgSizeBytes")
		if err := ValidatePositiveInt(size); err != nil {
			errors = append(errors, ValidationError{
				Key:     "server.maxMsgSizeBytes",
				Message: err.Error(),
			})
		}
	}

	errors = append(errors, validateHTTPServerConfig()...)

	errors = append(errors, validateSecurityHeaderConfig()...)

	// Validate auth.expiration if set
	if Config.Exists("auth.expiration") {
		duration := Config.Duration("auth.expiration")
		if err := ValidatePositiveDuration(duration); err != nil {
			errors = append(errors, ValidationError{
				Key:     "auth.expiration",
				Message: err.Error(),
			})
		}
	}

	return errors
}

// validateHTTPServerConfig validates the HTTP server limits and TLS version,
// if set. Keys that are null or blank count as unset (configIsSet).
func validateHTTPServerConfig() []ValidationError {
	var errors []ValidationError
	for _, key := range []string{
		"server.readHeaderTimeout", "server.readTimeout", "server.writeTimeout", "server.idleTimeout",
	} {
		if configIsSet(key) {
			if _, err := validateDurationValue(key); err != nil {
				errors = append(errors, ValidationError{Key: key, Message: err.Error()})
			}
		}
	}
	if key := "server.shutdownGracePeriod"; configIsSet(key) {
		if d, err := validateDurationValue(key); err != nil {
			errors = append(errors, ValidationError{Key: key, Message: err.Error()})
		} else if d == 0 {
			errors = append(errors, ValidationError{Key: key, Message: "must be positive, got: 0"})
		}
	}
	if configIsSet("server.maxHeaderBytes") {
		if err := validateMaxHeaderBytesValue("server.maxHeaderBytes"); err != nil {
			errors = append(errors, ValidationError{Key: "server.maxHeaderBytes", Message: err.Error()})
		}
	}
	// The TLS version is only checked when the configuration turns TLS on. A
	// server that enables TLS with WithTLS has it checked by New.
	if configIsSet("server.tls.minVersion") &&
		(configIsSet("server.tls.certFile") || configIsSet("server.tls.keyFile")) {
		if _, err := parseTLSMinVersion(Config.String("server.tls.minVersion")); err != nil {
			errors = append(errors, ValidationError{Key: "server.tls.minVersion", Message: err.Error()})
		}
	}
	return errors
}

// validateSecurityHeaderConfig validates the `server.security.*` values whose
// misreading would silently weaken or remove a header.
func validateSecurityHeaderConfig() []ValidationError {
	var errors []ValidationError

	// Both headers carry whole seconds. A bare number would be read as
	// nanoseconds and sent as 0: for HSTS that is `max-age=0`, which makes
	// browsers drop the policy.
	for _, key := range []string{"server.security.hstsExpiration", "server.security.corsMaxAge"} {
		if !configIsSet(key) {
			continue
		}
		d, err := validateDurationValue(key)
		if err == nil && d > 0 && d < time.Second {
			err = fmt.Errorf("must be 0 or at least 1s (the header is sent in whole seconds), got: %s", d)
		}
		if err != nil {
			errors = append(errors, ValidationError{Key: key, Message: err.Error()})
		}
	}

	// The deprecated spelling may stay next to the new one only if they agree.
	const xfoKey, oldXFOKey = "server.security.xFrameOptions", "server.security.xFramesOptions"
	if configIsSet(xfoKey) && configIsSet(oldXFOKey) {
		norm := func(key string) string { return strings.ToUpper(strings.TrimSpace(Config.String(key))) }
		if norm(xfoKey) != norm(oldXFOKey) {
			errors = append(errors, ValidationError{
				Key: xfoKey,
				Message: fmt.Sprintf("is %q but the deprecated key %s is %q; remove the deprecated key",
					Config.String(xfoKey), oldXFOKey, Config.String(oldXFOKey)),
			})
		}
	}
	return errors
}

// validateDurationValue checks that a config value is zero or a non-negative
// duration with a unit ("10s"), and returns it. koanf reads a bare number as
// nanoseconds and an unparsable string as zero; either would silently produce
// a broken or missing limit, so the raw value is checked here.
func validateDurationValue(key string) (time.Duration, error) {
	raw := strings.TrimSpace(fmt.Sprintf("%v", Config.Get(key)))
	if raw == "0" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("must be a duration with a unit, such as \"10s\" or \"8760h\" (units: ms, s, m, h), got: %q", raw)
	}
	return d, ValidateNonNegativeDuration(d)
}

// validateMaxHeaderBytesValue checks that a config value is a whole number of
// bytes, at least minMaxHeaderBytes. koanf reads "1MB" as 0, so the raw value
// is checked to give an error that names the real problem.
func validateMaxHeaderBytesValue(key string) error {
	raw := strings.TrimSpace(fmt.Sprintf("%v", Config.Get(key)))
	n, err := strconv.Atoi(raw)
	if err != nil {
		return fmt.Errorf("must be a size in bytes written as a whole number without a unit, such as 1048576, got: %q", raw)
	}
	if n < minMaxHeaderBytes {
		return fmt.Errorf("must be at least %d bytes, got: %d", minMaxHeaderBytes, n)
	}
	return nil
}

// FormatValidationErrors formats a slice of validation errors into a readable error message.
func FormatValidationErrors(errors []ValidationError) string {
	if len(errors) == 0 {
		return ""
	}

	var sb strings.Builder
	sb.WriteString("Configuration validation failed:\n")
	for _, err := range errors {
		sb.WriteString(fmt.Sprintf("  - %s\n", err.Error()))
	}
	sb.WriteString("\nFix these errors in prefab.yaml or environment variables and try again.")
	return sb.String()
}
