package libnetwork

import (
	"testing"

	"github.com/moby/moby/v2/daemon/libnetwork/netlabel"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// TestILNPOptionValues checks how the value of the ILNP option is read: it
// is a boolean as strconv.ParseBool reads one, and nothing else.
func TestILNPOptionValues(t *testing.T) {
	const (
		on      = "on"
		off     = "off"
		refused = "refused: "
	)
	notBool := func(value string) string {
		return refused + `value for option com.docker.network.ilnp "` + value + `" must be a boolean`
	}
	value := func(v string) map[string]string { return map[string]string{netlabel.ILNP: v} }

	tests := []struct {
		description string
		options     map[string]string
		expected    string
	}{
		// Positive.
		{description: "DDNS-079a true", options: value("true"), expected: on},
		{description: "DDNS-079b false", options: value("false"), expected: off},
		{description: "DDNS-079c TRUE, in capitals", options: value("TRUE"), expected: on},
		{description: "DDNS-079d t, the short form", options: value("t"), expected: on},
		{description: "DDNS-079e 0", options: value("0"), expected: off},

		// Negative.
		{description: "DDNS-079f on, not a Go bool", options: value("on"), expected: notBool("on")},
		{description: "DDNS-079g 2, a number that is not 0 or 1", options: value("2"), expected: notBool("2")},
		{description: "DDNS-079h tRuE, in mixed case", options: value("tRuE"), expected: notBool("tRuE")},

		// Boundary.
		{description: "DDNS-079i the empty string", options: value(""), expected: notBool("")},
		{description: "DDNS-079j no options at all", options: nil, expected: off},
		{description: "DDNS-079k other options and not this one", options: map[string]string{netlabel.EnableIPv6: "true"}, expected: off},

		// Corner.
		{description: "DDNS-079l true after a space", options: value(" true"), expected: notBool(" true")},
		{description: "DDNS-079m true before a newline, which the error shows escaped", options: value("true\n"), expected: refused + `value for option com.docker.network.ilnp "true\n" must be a boolean`},
		{description: "DDNS-079n a value with a quote in it, escaped as well", options: value(`tr"ue`), expected: refused + `value for option com.docker.network.ilnp "tr\"ue" must be a boolean`},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			enabled, err := parseILNPOption(tc.options)
			actual := off
			switch {
			case err != nil:
				actual = refused + err.Error()
				assert.Check(t, !enabled, "a refused value reads as on")
			case enabled:
				actual = on
			}
			assert.Check(t, is.Equal(actual, tc.expected))
		})
	}
}
