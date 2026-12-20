package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"unicode"

	"github.com/cplieger/cert-converter/internal/convert"
	"github.com/cplieger/go/envx/v3"
	"github.com/cplieger/go/masked"
)

// errEmptyPassword indicates the resolved PFX password is empty or blank (no
// visible character) and the PFX_ALLOW_EMPTY_PASSWORD opt-out is not set. Each
// return site appends the remedy for the channel that supplied the value.
var errEmptyPassword = errors.New(
	"the resolved PFX password is empty or blank, meaning it holds no visible character",
)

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

// passwordStatus is a non-secret classification of how well the resolved PFX password
// protects the private key inside every generated PFX file.
type passwordStatus string

// The PFX password classifications of classifyPassword. A resolved password is
// only ever empty or configured: the opt-out turns a blank one into the empty
// password.
const (
	// passwordEmpty means the password is empty.
	passwordEmpty passwordStatus = "empty"
	// passwordInvisibleOnly means the password consists only of whitespace and
	// default-ignorable code points (isInvisibleRune), such as a Hangul filler;
	// envx's own blank check lets some of them through.
	passwordInvisibleOnly passwordStatus = "invisible-only"
	// passwordConfigured means a real password was supplied.
	passwordConfigured passwordStatus = "configured"
)

// resolvedPassword is the outcome of the PFX-password channel resolution: the value, its
// status, whether it is a blank value the opt-out let through as the empty password
// (logPasswordDelivery reports it, so warnPasswordStrength's generic guidance is
// suppressed), and the path of the file that supplied it, if one did.
type resolvedPassword struct {
	Value    masked.Secret
	Status   passwordStatus
	FilePath string
	Blank    bool
}

// resolvePassword resolves the PFX password from the two channels, classifies it once, and
// applies both startup refusals.
func resolvePassword() (resolvedPassword, error) {
	var blankSecret error
	secret, source, secretErr := envx.SecretWithSource(pfxPasswordKey)
	password := secret.Reveal()
	channel := passwordChannel(source)
	if secretErr != nil {
		var missing *envx.MissingError
		switch {
		case errors.As(secretErr, &missing):
			password = ""
		case errors.Is(secretErr, envx.ErrBlankSecret):
			password, blankSecret = "", secretErr
		default:
			return resolvedPassword{}, secretErr
		}
	}
	status := classifyPassword(password)
	// A value envx refused as blank and an invisible-only one envx returned are
	// both blank, on either channel: PFX_ALLOW_EMPTY_PASSWORD lets either through
	// as the empty password, so the opt-out means one thing whichever check found
	// the value blank.
	blank := blankSecret != nil || status == passwordInvisibleOnly
	allowEmpty, allowEmptyRecognized := allowEmptyPassword(os.Getenv("PFX_ALLOW_EMPTY_PASSWORD"))
	warnUnrecognizedAllowEmptyPassword(allowEmptyRecognized)
	if status != passwordConfigured && !allowEmpty {
		remedy := emptyOutputEnvRemedy
		if source == envx.SecretSourceFile {
			remedy = emptyOutputFileRemedy
		}
		switch {
		case blankSecret != nil:
			return resolvedPassword{}, fmt.Errorf("%w: %w. %s", errEmptyPassword, blankSecret, remedy)
		case source == envx.SecretSourceFile:
			// An invisible-only value envx took is blank only after
			// classification, so envx carries no error naming the channel here.
			return resolvedPassword{}, fmt.Errorf("%w. The value was supplied via %s. %s", errEmptyPassword, channel, remedy)
		}
		return resolvedPassword{}, fmt.Errorf("%w. %s", errEmptyPassword, remedy)
	}
	if blank {
		password, status = "", passwordEmpty
	}
	if err := checkPasswordEncodable(password); err != nil {
		return resolvedPassword{}, fmt.Errorf("%w. The value was supplied via %s", err, channel)
	}
	logPasswordDelivery(source, password, blank)
	return resolvedPassword{
		Value:    masked.NewSecret(password),
		Status:   status,
		FilePath: secretFilePath(pfxPasswordKey, source),
		Blank:    blank,
	}, nil
}

// pfxPasswordKey is the output bundle password's secret key.
var pfxPasswordKey = envx.K("PFX_PASSWORD")

// secretFilePath is the path KEY_FILE names when that file supplied KEY's value.
// envx accepted the same path a moment earlier, so the check cannot fail here.
func secretFilePath(key envx.Key, source envx.SecretSource) string {
	if source != envx.SecretSourceFile {
		return ""
	}
	path, _, _ := envx.SecretFilePath(key)
	return path
}

// classifyPassword classifies a value envx returned, after envx refused its own
// blank set as ErrBlankSecret. The empty-password guards, the weak-password WARN
// and the startup status line all read this one answer.
func classifyPassword(password string) passwordStatus {
	switch {
	case password == "":
		return passwordEmpty
	case isInvisibleOnly(password):
		return passwordInvisibleOnly
	default:
		return passwordConfigured
	}
}

// isInvisibleOnly reports whether every rune of a non-empty password is
// whitespace or a default-ignorable code point (isInvisibleRune).
func isInvisibleOnly(password string) bool {
	return !strings.ContainsFunc(password, func(r rune) bool {
		return !unicode.IsSpace(r) && !isInvisibleRune(r)
	})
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
// unless logPasswordDelivery already reported the blank value that caused it. A
// configured password logs nothing beyond the non-secret status in the startup
// line.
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

// isInvisibleRune reports whether r is a Default_Ignorable_Code_Point, built as
// DerivedCoreProperties.txt (Unicode 17.0.0) builds it: Other_Default_Ignorable_Code_Point,
// Cf and Variation_Selector, less White_Space, Prepended_Concatenation_Mark, the
// interlinear annotation controls U+FFF9..U+FFFB and the Egyptian hieroglyph
// format controls U+13430..U+13440. Whether PKCS#12 can encode a password is a
// separate check (checkPasswordEncodable).
func isInvisibleRune(r rune) bool {
	switch {
	case unicode.Is(unicode.White_Space, r), unicode.Is(unicode.Prepended_Concatenation_Mark, r),
		r >= 0xFFF9 && r <= 0xFFFB, r >= 0x13430 && r <= 0x13440:
		return false
	}
	return unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) ||
		unicode.Is(unicode.Cf, r) ||
		unicode.Is(unicode.Variation_Selector, r)
}
