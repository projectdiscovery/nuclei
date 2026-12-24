package generators

import (
	"math"
	"strconv"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

// newTestIterator builds an iterator the way NewIterator does, from payload sets
// of the given sizes.
func newTestIterator(attackType AttackType, sizes ...int) *Iterator {
	payloads := make([]*payloadIterator, 0, len(sizes))
	for index, size := range sizes {
		values := make([]string, size)
		if size <= 8 {
			for valueIndex := range values {
				values[valueIndex] = strconv.Itoa(index) + "-" + strconv.Itoa(valueIndex)
			}
		}
		payloads = append(payloads, &payloadIterator{name: string(rune('a' + index)), values: values})
	}
	iterator := &Iterator{Type: attackType, payloads: payloads}
	iterator.totalExact = exactTotal(attackType, payloads)
	return iterator
}

// A clusterbomb of four 60,000-line payloads has 12,960,000,000,000,000,000
// combinations, more than an int64 holds. Multiplying those lengths into an int
// wrapped into a wrong number, and on a 32-bit build it wrapped into a negative
// one, which the iterator's position check reads as "finished": the template
// sent nothing and reported nothing.
func TestClusterbombTotalDoesNotWrap(t *testing.T) {
	iterator := newTestIterator(ClusterBombAttack, 60_000, 60_000, 60_000, 60_000)

	require.Equal(t, uint64(12_960_000_000_000_000_000), iterator.totalExact)
	require.Equal(t, math.MaxInt, iterator.Total())
	require.Equal(t, math.MaxInt, iterator.Remaining())
}

// A total too large for an int must not stop the iterator: it still has to send
// its real combinations, and the count it reports is only clamped for display.
func TestClusterbombWithAClamppedTotalStillIterates(t *testing.T) {
	iterator := newTestIterator(ClusterBombAttack, 60_000, 60_000, 60_000, 60_000)

	values, ok := iterator.Value()
	require.True(t, ok, "a clamped total must not stop the first combination")
	require.Len(t, values, 4)
}

// Every combination is visited exactly once, which is what the exact count is
// for.
func TestClusterbombVisitsEveryCombination(t *testing.T) {
	iterator := newTestIterator(ClusterBombAttack, 2, 2, 2)

	seen := make(map[string]struct{})
	for {
		values, ok := iterator.Value()
		if !ok {
			break
		}
		key := ""
		for _, name := range []string{"a", "b", "c"} {
			key += values[name].(string) + "|"
		}
		seen[key] = struct{}{}
	}
	require.Len(t, seen, 8)
	require.Equal(t, 0, iterator.Remaining())
}

// The same defect through the public path: a template with four 60,000-line
// payload sets builds a generator whose total wrapped negative, so the iterator
// stopped before its first combination.
func TestClusterbombGeneratorTotalDoesNotWrap(t *testing.T) {
	values := make([]string, 60_000)
	generator, err := New(map[string]interface{}{"a": values, "b": values, "c": values, "d": values}, ClusterBombAttack, "", nil, "", &types.Options{})
	require.NoError(t, err)

	iterator := generator.NewIterator()
	require.Equal(t, math.MaxInt, iterator.Total())
	_, ok := iterator.Value()
	require.True(t, ok, "the first combination has to be sent")
}

// An empty payload set makes a clusterbomb have no combinations. The sets arrive
// in map order, so the emptiness has to be checked before the product can
// saturate: a saturated count over a zero-size set divides by zero on the first
// combination.
//
// Five 60,000-line sets, not four: 60,000^4 is about 1.3e19, which still fits a
// uint64, so a product-first loop reaches the empty set and returns 0 for the
// right answer by luck. The fifth set saturates the product first, which is the
// case the guard exists for.
func TestClusterbombEmptyPayloadSetCountsZero(t *testing.T) {
	iterator := newTestIterator(ClusterBombAttack, 60_000, 60_000, 60_000, 60_000, 60_000, 0)

	require.Equal(t, uint64(0), iterator.totalExact)
	require.Equal(t, 0, iterator.Total())
	_, ok := iterator.Value()
	require.False(t, ok)
}

// A random order is a permutation of every combination, which needs an index per
// combination. Above an int the iterator has to stay sequential rather than
// shuffle a clamped subset and repeat combinations.
func TestClusterbombRandomOrderStaysSequentialAboveInt(t *testing.T) {
	values := make([]string, 60_000)
	generator, err := New(map[string]interface{}{"a": values, "b": values, "c": values, "d": values}, ClusterBombAttack, "", nil, "", &types.Options{PayloadRandomOrder: true})
	require.NoError(t, err)

	iterator := generator.NewIterator()
	require.Nil(t, iterator.perm, "a permutation cannot cover a count that does not fit an int")
	_, ok := iterator.Value()
	require.True(t, ok)
}
