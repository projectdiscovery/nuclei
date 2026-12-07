package operators

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMakeDynamicValuesCallback(t *testing.T) {
	input := map[string][]string{
		"a": {"1", "2"},
		"b": {"3"},
		"c": {},
		"d": {"A", "B", "C"},
	}

	count := 0
	MakeDynamicValuesCallback(input, true, func(data map[string]interface{}) bool {
		count++
		require.Len(t, data, 3, "could not get correct output length")
		return false
	})
	require.Equal(t, 3, count, "could not get correct result count")

	t.Run("all", func(t *testing.T) {
		input := map[string][]string{
			"a": {"1"},
			"b": {"2"},
			"c": {"3"},
		}

		count := 0
		MakeDynamicValuesCallback(input, true, func(data map[string]interface{}) bool {
			count++
			require.Len(t, data, 3, "could not get correct output length")
			return false
		})
		require.Equal(t, 1, count, "could not get correct result count")
	})

	t.Run("first", func(t *testing.T) {
		input := map[string][]string{
			"a": {"1", "2"},
			"b": {"3"},
			"c": {},
			"d": {"A", "B", "C"},
		}

		count := 0
		MakeDynamicValuesCallback(input, false, func(data map[string]interface{}) bool {
			count++
			require.Len(t, data, 3, "could not get correct output length")
			return false
		})
		require.Equal(t, 1, count, "could not get correct result count")
	})
}

// An unknown matchers-condition must be a compile error. Falling back to the
// zero value behaves as OR at match time, so an unsupported value like "xor" would report
// findings when any single matcher matches.
func TestCompileRejectsUnknownMatchersCondition(t *testing.T) {
	operator := &Operators{MatchersCondition: "xor"}
	err := operator.Compile()
	require.Error(t, err)
	require.Contains(t, err.Error(), "unknown matchers-condition")

	for _, valid := range []string{"", "and", "or"} {
		operator := &Operators{MatchersCondition: valid}
		require.NoError(t, operator.Compile(), "condition %q must compile", valid)
	}
}
