package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/cplieger/cert-converter/internal/convert"
	"github.com/cplieger/go/envx/v3"
	"github.com/cplieger/go/masked"
)

// errEmptyPassword indicates the resolved PFX password is empty or blank (made
// only of White_Space or Default_Ignorable_Code_Point characters) and the
// PFX_ALLOW_EMPTY_PASSWORD opt-out is not enabled. Each return site appends the
// remedy for the channel that supplied the value.
var errEmptyPassword = errors.New("the resolved PFX password is empty or blank")

// The remedies for errEmptyPassword: a configured file wins over PFX_PASSWORD,
// so setting PFX_PASSWORD alone cannot fix a blank file.
const (
	emptyOutputFileRemedy = "Write a password into the file PFX_PASSWORD_FILE names, or unset PFX_PASSWORD_FILE and set PFX_PASSWORD, " +
		"or set PFX_ALLOW_EMPTY_PASSWORD=true"
	emptyOutputEnvRemedy = "Set PFX_PASSWORD, or set PFX_ALLOW_EMPTY_PASSWORD=true"
)

// errUnencodablePassword indicates the configured password contains invalid UTF-8,
// a non-BMP rune, or an embedded NUL and cannot be represented safely by PKCS#12.
var errUnencodablePassword = errors.New("the configured PFX password cannot be encoded by PKCS#12")

// passwordStatus records, without the secret, whether the resolved PFX password
// is empty or configured.
type passwordStatus string

// The resolved password statuses. envx refuses a blank value, so a resolved
// password is empty (unset, or blank under the opt-out) or configured.
const (
	// passwordEmpty means the password is empty.
	passwordEmpty passwordStatus = "empty"
	// passwordConfigured means a real password was supplied.
	passwordConfigured passwordStatus = "configured"
)

// resolvedPassword is the outcome of the PFX-password channel resolution: the value, its
// status, whether it is a blank value the opt-out let through as the empty password
// (logPasswordDelivery reports it, so warnPasswordStrength's generic guidance is
// suppressed), and the path of the selected PFX_PASSWORD_FILE, a blank one included.
type resolvedPassword struct {
	Value    masked.Secret
	Status   passwordStatus
	FilePath string
	Blank    bool
}

// resolvePassword resolves the PFX password from the two channels. An unset or
// blank value is the empty password, refused unless PFX_ALLOW_EMPTY_PASSWORD is
// enabled, with the remedy for the channel envx selected; any other value must
// pass the encoding check. envx reports a blank value on either channel as
// ErrBlankSecret and both channels unset as a MissingError, the two empty cases;
// its other errors, such as a refused path or an unreadable file, pass through.
func resolvePassword() (resolvedPassword, error) {
	secret, source, secretErr := envx.SecretWithSource(pfxPasswordKey)
	var missing *envx.MissingError
	blank := errors.Is(secretErr, envx.ErrBlankSecret)
	if secretErr != nil && !blank && !errors.As(secretErr, &missing) {
		return resolvedPassword{}, secretErr
	}
	password := secret.Reveal()
	status := passwordConfigured
	if password == "" {
		status = passwordEmpty
	}
	allowEmpty, allowEmptyRecognized := allowEmptyPassword(os.Getenv("PFX_ALLOW_EMPTY_PASSWORD"))
	warnUnrecognizedAllowEmptyPassword(allowEmptyRecognized)
	if status == passwordEmpty && !allowEmpty {
		remedy := emptyOutputEnvRemedy
		if source == envx.SecretSourceFile {
			remedy = emptyOutputFileRemedy
		}
		if blank {
			return resolvedPassword{}, fmt.Errorf("%w: %w. %s", errEmptyPassword, secretErr, remedy)
		}
		return resolvedPassword{}, fmt.Errorf("%w. %s", errEmptyPassword, remedy)
	}
	if err := checkPasswordEncodable(password); err != nil {
		return resolvedPassword{}, fmt.Errorf("%w. The value was supplied via %s", err, passwordChannel(source))
	}
	logPasswordDelivery(source, password, blank)
	return resolvedPassword{
		Value:    masked.NewSecret(password),
		Status:   status,
		FilePath: secretFilePath(pfxPasswordKey, source),
		Blank:    blank,
	}, nil
}

var pfxPasswordKey = envx.K("PFX_PASSWORD")

// secretFilePath answers the path KEY_FILE names when envx selected that file
// for KEY, a blank file accepted under the opt-out included.
func secretFilePath(key envx.Key, source envx.SecretSource) string {
	if source != envx.SecretSourceFile {
		return ""
	}
	path, _, _ := envx.SecretFilePath(key)
	return path
}

// allowEmptyPassword reports whether PFX_ALLOW_EMPTY_PASSWORD opts out of the
// empty-password guard.
func allowEmptyPassword(raw string) (allow, recognized bool) {
	trimmed := strings.TrimSpace(raw)
	switch {
	case strings.EqualFold(trimmed, "true"):
		return true, true
	case trimmed == "" || strings.EqualFold(trimmed, envFalseValue):
		// The documented, default-safe spellings: accepted silently, because
		// warning on them would fire on every startup of a correct deployment.
		return false, true
	default:
		return false, false
	}
}

// warnUnrecognizedAllowEmptyPassword reports a PFX_ALLOW_EMPTY_PASSWORD value that
// matches neither documented spelling (1/yes/on are deliberately rejected).
// Unlike the other unrecognized-setting warnings it omits the raw value: a
// Compose file that fills the opt-out from the password's secret by mistake
// would otherwise write the password to the log.
func warnUnrecognizedAllowEmptyPassword(recognized bool) {
	if recognized {
		return
	}
	slog.Warn("unrecognized PFX_ALLOW_EMPTY_PASSWORD, treating as false", "expected", "true or false")
}

// checkPasswordEncodable rejects password shapes PKCS#12 cannot preserve.
func checkPasswordEncodable(password string) error {
	if err := convert.ValidatePasswordEncoding(password); err != nil {
		return fmt.Errorf("%w: %s", errUnencodablePassword, err)
	}
	return nil
}

// passwordChannel names the environment variable an operator must edit to change the
// configured PFX password.
func passwordChannel(source envx.SecretSource) string {
	if source == envx.SecretSourceFile {
		return "PFX_PASSWORD_FILE"
	}
	return "PFX_PASSWORD"
}

// warnPasswordStrength warns when generated PFX files carry the empty password,
// unless logPasswordDelivery already reported the blank value that caused it.
func warnPasswordStrength(status passwordStatus, blankReported bool) {
	if status != passwordEmpty || blankReported {
		return
	}
	slog.Warn("PFX_PASSWORD is empty; generated PFX files protect the private key with an empty password",
		"remediation", "set PFX_PASSWORD, or point PFX_PASSWORD_FILE at a mounted secret")
}

// logPasswordDelivery reports the resolved source and actionable delivery problems
// without logging the password itself. blank is a blank value the opt-out let
// through as the empty password.
func logPasswordDelivery(source envx.SecretSource, password string, blank bool) {
	switch {
	case blank && source == envx.SecretSourceFile:
		slog.Warn("PFX_PASSWORD_FILE is blank; starting with an empty PFX password because PFX_ALLOW_EMPTY_PASSWORD is set",
			"source", passwordChannel(source),
			"remediation", "write the secret into the mounted file so generated PFX files protect the private key")
		return
	case blank:
		slog.Warn("PFX_PASSWORD is blank; starting with an empty PFX password because PFX_ALLOW_EMPTY_PASSWORD is set",
			"source", passwordChannel(source),
			"remediation", "set PFX_PASSWORD to a real value so generated PFX files protect the private key (check for stray quotes or spaces in the env file)")
		return
	case password == "":
		// Unset: warnPasswordStrength reports the empty password.
		return
	case source == envx.SecretSourceFile:
		slog.Info("PFX password configured", "source", passwordChannel(source))
	}
	// Channel-agnostic: once envx has removed at most one trailing line ending
	// from a file, any edge whitespace left is part of the password, however
	// it arrived.
	if password != strings.TrimSpace(password) {
		slog.Warn("the PFX password has leading or trailing whitespace, which is part of the password embedded in every PFX file",
			"source", passwordChannel(source),
			"remediation", "remove the surrounding whitespace, or keep it deliberately and reproduce it exactly wherever the .pfx is opened (stray quotes in an env file, or an editor padding the mounted secret, are the usual causes)")
	}
}
