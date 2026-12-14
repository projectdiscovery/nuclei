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
	iterator.total = iterator.Total()
	return iterator
}

// A clusterbomb of three 2,100,000-line payloads has 9,261,000,000,000,000,000
// combinations. Multiplying those lengths into an int wrapped into a wrong
// number, and on a 32-bit build it wrapped into a negative one, which the
// iterator's position check reads as "finished": the template sent nothing and
// reported nothing.
func TestClusterbombTotalDoesNotWrap(t *testing.T) {
	iterator := newTestIterator(ClusterBombAttack, 2_100_000, 2_100_000, 2_100_000)

	require.Equal(t, uint64(9_261_000_000_000_000_000), iterator.totalExact)
	require.Equal(t, maxInt, iterator.Total())
	require.Equal(t, maxInt, iterator.Remaining())
}

// The same arithmetic has to hold on a 32-bit build, where the count overflows
// far earlier. The bound is a parameter so both paths run on either build.
func TestClusterbombTotalClampsAtTheBuildLimit(t *testing.T) {
	// 1300^3 = 2,197,000,000, which a 32-bit int cannot hold.
	iterator := newTestIterator(ClusterBombAttack, 1300, 1300, 1300)

	require.Equal(t, uint64(2_197_000_000), iterator.totalExact)
	require.Equal(t, uint64(math.MaxInt32), clampTotal(iterator.totalExact, math.MaxInt32))
	require.Equal(t, uint64(2_197_000_000), clampTotal(iterator.totalExact, math.MaxInt64))
}

// A total too large for an int must not stop the iterator: it still has to send
// its real combinations, and the count it reports is only clamped for display.
func TestClusterbombWithAClamppedTotalStillIterates(t *testing.T) {
	iterator := newTestIterator(ClusterBombAttack, 2_100_000, 2_100_000, 2_100_000)

	values, ok := iterator.Value()
	require.True(t, ok, "a clamped total must not stop the first combination")
	require.Len(t, values, 3)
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

// The same defect through the public path: a template with three 2,100,000-line
// payload sets builds a generator whose total wrapped negative, so the iterator
// stopped before its first combination.
func TestClusterbombGeneratorTotalDoesNotWrap(t *testing.T) {
	values := make([]string, 2_100_000)
	generator, err := New(map[string]interface{}{"a": values, "b": values, "c": values}, ClusterBombAttack, "", nil, "", &types.Options{})
	require.NoError(t, err)

	iterator := generator.NewIterator()
	require.Equal(t, maxInt, iterator.Total())
	_, ok := iterator.Value()
	require.True(t, ok, "the first combination has to be sent")
}

// An empty payload set makes a clusterbomb have no combinations. The sets arrive
// in map order, so the emptiness has to be checked before the product can
// saturate: a saturated count over a zero-size set divides by zero on the first
// combination.
func TestClusterbombEmptyPayloadSetCountsZero(t *testing.T) {
	iterator := newTestIterator(ClusterBombAttack, 1_000_000, 1_000_000, 1_000_000, 1_000_000, 0)

	require.Equal(t, uint64(0), iterator.totalExact)
	require.Equal(t, 0, iterator.Total())
	_, ok := iterator.Value()
	require.False(t, ok)
}

// A random order is a permutation of every combination, which needs an index per
// combination. Above an int the iterator has to stay sequential rather than
// shuffle a clamped subset and repeat combinations.
func TestClusterbombRandomOrderStaysSequentialAboveInt(t *testing.T) {
	values := make([]string, 2_100_000)
	generator, err := New(map[string]interface{}{"a": values, "b": values, "c": values}, ClusterBombAttack, "", nil, "", &types.Options{PayloadRandomOrder: true})
	require.NoError(t, err)

	iterator := generator.NewIterator()
	require.Nil(t, iterator.perm, "a permutation cannot cover a count that does not fit an int")
	_, ok := iterator.Value()
	require.True(t, ok)
}
