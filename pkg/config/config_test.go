package config

import (
	"testing"
	"time"
)

func TestGetEnvTimeDuration(t *testing.T) {
	const key = "KUBENPU_TEST_DURATION"
	const fallback = 5 * time.Second

	cases := []struct {
		name  string
		value string
		want  time.Duration
	}{
		{name: "valid", value: "10", want: 10 * time.Second},
		{name: "largest valid", value: "9223372036", want: 9223372036 * time.Second},
		{name: "empty", value: "", want: fallback},
		{name: "zero", value: "0", want: fallback},
		{name: "negative", value: "-5", want: fallback},
		{name: "not a number", value: "5s", want: fallback},
		{name: "overflow", value: "9223372037", want: fallback},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(key, tc.value)

			if got := getEnvTimeDuration(key, fallback); got != tc.want {
				t.Errorf("getEnvTimeDuration(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}

	t.Run("unset", func(t *testing.T) {
		if got := getEnvTimeDuration("KUBENPU_TEST_DURATION_UNSET", fallback); got != fallback {
			t.Errorf("getEnvTimeDuration() = %v, want %v", got, fallback)
		}
	})
}
