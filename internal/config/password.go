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

// errEmptyPassword indicates the resolved PFX password is blank — empty, entirely
// Unicode whitespace, or entirely invisible formatting runes — and the
// PFX_ALLOW_EMPTY_PASSWORD opt-out is not set. Each return site appends the
// remedy for the channel that supplied the value.
var errEmptyPassword = errors.New(
	"the resolved PFX password is empty or blank, meaning whitespace-only or invisible formatting characters only",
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

// The PFX password classifications reported by classifyPassword.
const (
	// passwordEmpty means the resolved password is empty.
	passwordEmpty passwordStatus = "empty"
	// passwordWhitespaceOnly means the password consists only of whitespace,
	// which is effectively no protection.
	passwordWhitespaceOnly passwordStatus = "whitespace-only"
	// passwordInvisibleOnly means the password consists only of invisible runes
	// and at least one of them is invisible rather than whitespace — a format
	// character, a variation selector, or another default-ignorable code point: a
	// secret file holding nothing but a byte-order mark an editor added, or a
	// pasted zero-width space.
	passwordInvisibleOnly passwordStatus = "invisible-only"
	// passwordConfigured means a real password was supplied.
	passwordConfigured passwordStatus = "configured"
)

// resolvedPassword is the outcome of the PFX-password channel resolution: the value, its
// classification, the variable an operator must edit to change it, whether a blank
// secret FILE is what the opt-out let through (suppresses warnPasswordStrength's generic
// guidance), and the path of the file that supplied it, if one did.
type resolvedPassword struct {
	Value     masked.Secret
	Status    passwordStatus
	Channel   string
	FilePath  string
	BlankFile bool
}

// resolvePassword resolves the PFX password from the two channels, classifies it once, and
// applies both startup refusals.
func resolvePassword() (resolvedPassword, error) {
	var blankSecretFile error
	secret, source, _, secretErr := envx.SecretWithSource("PFX_PASSWORD")
	password := secret.Reveal()
	channel := passwordChannel(source)
	if secretErr != nil {
		var missing *envx.MissingError
		switch {
		case errors.As(secretErr, &missing):
			password = ""
		case errors.Is(secretErr, envx.ErrBlankSecretFile):
			// Route through the same opt-out as a blank environment value, so
			// PFX_ALLOW_EMPTY_PASSWORD means one thing on both channels.
			password, blankSecretFile = "", secretErr
		default:
			return resolvedPassword{}, secretErr
		}
	}
	status := classifyPassword(password)
	allowEmpty, allowEmptyRecognized := allowEmptyPassword(os.Getenv("PFX_ALLOW_EMPTY_PASSWORD"))
	warnUnrecognizedAllowEmptyPassword(allowEmptyRecognized)
	// Asked before the blank guard: the invisible-rune class includes the
	// supplementary variation selectors (U+E0100-U+E01EF), which are non-BMP and so
	// unencodable by PKCS#12 regardless of blankness.
	if err := checkPasswordEncodable(password); err != nil {
		return resolvedPassword{}, fmt.Errorf("%w. The value was supplied via %s", err, channel)
	}
	if status != passwordConfigured && !allowEmpty {
		switch {
		case blankSecretFile != nil:
			return resolvedPassword{}, fmt.Errorf("%w: %w. %s", errEmptyPassword, blankSecretFile, emptyOutputFileRemedy)
		case source == envx.SecretSourceFile:
			// An invisible-only mounted secret is blank only after
			// classification, so envx carries no error naming the channel here.
			return resolvedPassword{}, fmt.Errorf("%w. The value was supplied via %s. %s", errEmptyPassword, channel, emptyOutputFileRemedy)
		}
		return resolvedPassword{}, fmt.Errorf("%w. %s", errEmptyPassword, emptyOutputEnvRemedy)
	}
	// Below every refusal, so a file that stops startup never draws advice to
	// remove the working PFX_PASSWORD.
	warnBothPasswordChannels(source, status)
	logPasswordDelivery(source, password, status, blankSecretFile != nil)
	return resolvedPassword{
		Value:     masked.NewSecret(password),
		Status:    status,
		Channel:   channel,
		FilePath:  secretFilePath("PFX_PASSWORD", source),
		BlankFile: blankSecretFile != nil,
	}, nil
}

// secretFilePath is the path KEY_FILE names when that file supplied KEY's value.
// envx accepted the same path a moment earlier, so the check cannot fail here.
func secretFilePath(key envx.Key, source envx.SecretSource) string {
	if source != envx.SecretSourceFile {
		return ""
	}
	path, _, _ := envx.SecretFilePath(key)
	return path
}

// classifyPassword is the single home for the blank-password predicate: every consumer
// (the empty-password guard, the weak-password WARN, the startup status line, the
// both-channels WARN) derives from it, so they cannot drift.
func classifyPassword(password string) passwordStatus {
	switch {
	case password == "":
		return passwordEmpty
	case strings.TrimSpace(password) == "":
		return passwordWhitespaceOnly
	case isInvisibleOnly(password):
		return passwordInvisibleOnly
	default:
		return passwordConfigured
	}
}

// isInvisibleOnly reports whether every rune of a non-empty password is invisible:
// whitespace, or a rune that renders as nothing — a Unicode FORMAT character (Cf)
// such as a byte-order mark, a zero-width space or a soft hyphen, a variation
// selector, or another default-ignorable code point.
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

// warnBothPasswordChannels warns when a file that was read won over a non-blank
// PFX_PASSWORD, because only one of them takes effect. status classifies the
// file's value: a blank one let through by the opt-out means the operator's
// password was discarded, so the remedy is the file, not PFX_PASSWORD.
func warnBothPasswordChannels(source envx.SecretSource, status passwordStatus) {
	if source != envx.SecretSourceFile || classifyPassword(os.Getenv("PFX_PASSWORD")) != passwordConfigured {
		return
	}
	remediation := "remove PFX_PASSWORD from the environment so there is one place to change the secret"
	if status != passwordConfigured {
		// The ignored PFX_PASSWORD was never checked for PKCS#12, so the advice
		// to switch to it carries that condition.
		remediation = "write a usable password to the file PFX_PASSWORD_FILE names, or set a PKCS#12-encodable PFX_PASSWORD and unset PFX_PASSWORD_FILE"
	}
	slog.Warn("both PFX_PASSWORD and PFX_PASSWORD_FILE are set; the file wins and PFX_PASSWORD is ignored",
		"source", passwordChannel(source),
		"remediation", remediation)
}

// passwordChannel names the environment variable an operator must edit to change the
// configured PFX password.
func passwordChannel(source envx.SecretSource) string {
	if source == envx.SecretSourceFile {
		return "PFX_PASSWORD_FILE"
	}
	return "PFX_PASSWORD"
}

// warnPasswordStrength warns when the password offers no real protection.
func warnPasswordStrength(status passwordStatus, channel string, blankFileReported bool) {
	switch status {
	case passwordEmpty:
		if blankFileReported {
			return
		}
		slog.Warn("PFX_PASSWORD is empty; generated PFX files protect the private key with an empty password",
			"remediation", "set PFX_PASSWORD, or point PFX_PASSWORD_FILE at a mounted secret")
	case passwordWhitespaceOnly:
		slog.Warn("PFX_PASSWORD is whitespace-only; generated PFX files are protected by that whitespace string, which is effectively no protection",
			"remediation", "set PFX_PASSWORD to a real value (check for stray quotes or spaces in the env file)")
	case passwordInvisibleOnly:
		slog.Warn("the PFX password consists only of invisible Unicode formatting characters (byte-order mark, zero-width space, or soft hyphen); generated PFX files are protected by a password nobody can reproduce from the secret's visible contents",
			"source", channel,
			"remediation", "rewrite the secret without the invisible characters (an editor saving the secret file as \"UTF-8 with BOM\" is the usual cause; printf %s writes the value verbatim)")
	case passwordConfigured:
		// The healthy case: the value is a secret, so nothing beyond the
		// non-secret status in the startup line is logged.
	}
}

// logPasswordDelivery reports the resolved source and actionable delivery problems
// without logging the password itself.
func logPasswordDelivery(source envx.SecretSource, password string, status passwordStatus, blankSecretFile bool) {
	blank := status != passwordConfigured
	if source == envx.SecretSourceFile {
		switch {
		case blankSecretFile:
			slog.Warn("PFX_PASSWORD_FILE is blank; starting with an empty PFX password because PFX_ALLOW_EMPTY_PASSWORD is set",
				"source", passwordChannel(source),
				"remediation", "write the secret into the mounted file so generated PFX files protect the private key")
		case blank:
			// An invisible-only value: envx judges blankness on trimmed content,
			// and an invisible rune is not whitespace, so no envx warning fires.
		default:
			slog.Info("PFX password configured", "source", passwordChannel(source))
		}
	}
	// warnPasswordStrength already reports a blank value with its own remediation.
	if blank {
		return
	}
	// Channel-agnostic: envx delivers the configured value verbatim on both
	// channels, so edge whitespace is part of the password however it arrived.
	if password != strings.TrimSpace(password) {
		slog.Warn("the PFX password has leading or trailing whitespace, which is part of the password embedded in every PFX file",
			"source", passwordChannel(source),
			"remediation", "remove the surrounding whitespace, or keep it deliberately and reproduce it exactly wherever the .pfx is opened (stray quotes in an env file, or an editor padding the mounted secret, are the usual causes)")
	}
}

// isInvisibleRune reports whether r renders as nothing at all.
func isInvisibleRune(r rune) bool {
	return unicode.Is(unicode.Cf, r) ||
		unicode.Is(unicode.Variation_Selector, r) ||
		unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r)
}
