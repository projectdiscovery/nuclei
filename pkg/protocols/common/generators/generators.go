// Inspired from https://github.com/ffuf/ffuf/blob/master/pkg/input/input.go

package generators

import (
	"maps"
	"math"
	"math/rand"

	"github.com/pkg/errors"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// PayloadGenerator is the generator struct for generating payloads
type PayloadGenerator struct {
	Type     AttackType
	catalog  catalog.Catalog
	payloads map[string][]string
	options  *types.Options
}

// New creates a new generator structure for payload generation
func New(payloads map[string]interface{}, attackType AttackType, templatePath string, catalog catalog.Catalog, customAttackType string, opts *types.Options) (*PayloadGenerator, error) {
	if attackType.String() == "" {
		attackType = BatteringRamAttack
	}

	// Resolve payload paths if they are files.
	payloadsFinal := make(map[string]interface{})
	for payloadName, v := range payloads {
		switch value := v.(type) {
		case map[interface{}]interface{}:
			values, err := parsePayloadsWithAggression(payloadName, value, opts.FuzzAggressionLevel)
			if err != nil {
				return nil, errors.Wrap(err, "could not parse payloads with aggression")
			}
			maps.Copy(payloadsFinal, values)
		default:
			payloadsFinal[payloadName] = v
		}
	}

	generator := &PayloadGenerator{catalog: catalog, options: opts}
	if err := generator.validate(payloadsFinal, templatePath); err != nil {
		return nil, err
	}

	compiled, err := generator.loadPayloads(payloadsFinal, templatePath)
	if err != nil {
		return nil, err
	}
	generator.Type = attackType
	generator.payloads = compiled

	if customAttackType != "" {
		attackTypeNew, err := toAttackType(customAttackType)
		if err != nil {
			return nil, errors.Wrap(err, "could not parse custom attack-type")
		}
		generator.Type = attackTypeNew
	}
	// Validate the batteringram payload set against the effective attack
	// type: the CLI -attack-type override above replaces the template's
	// own type, so a check against the parameter would let an override to
	// batteringram slip through with multiple payload sets and silently
	// emit requests with unfilled payload positions.
	if generator.Type == BatteringRamAttack {
		if len(payloadsFinal) != 1 {
			return nil, errors.New("batteringram must have single payload set")
		}
	}
	return generator, nil
}

type aggressionLevelToPayloads struct {
	Low    []interface{}
	Medium []interface{}
	High   []interface{}
}

// parsePayloadsWithAggression parses the payloads with the aggression level
//
// Three aggression are supported -
//   - low
//   - medium
//   - high
//
// low is the default level. If medium is specified, all templates from
// low and medium are executed. Similarly with high, including all templates
// from low, medium, high.
func parsePayloadsWithAggression(name string, v map[interface{}]interface{}, aggression string) (map[string]interface{}, error) {
	payloadsLevels := &aggressionLevelToPayloads{}

	for k, v := range v {
		if _, ok := v.([]interface{}); !ok {
			return nil, errors.Errorf("only lists are supported for aggression levels payloads")
		}
		var ok bool
		switch k {
		case "low":
			payloadsLevels.Low, ok = v.([]interface{})
		case "medium":
			payloadsLevels.Medium, ok = v.([]interface{})
		case "high":
			payloadsLevels.High, ok = v.([]interface{})
		default:
			return nil, errors.Errorf("invalid aggression level %s specified for %s", k, name)
		}
		if !ok {
			return nil, errors.Errorf("invalid aggression level %s specified for %s", k, name)
		}
	}

	payloads := make(map[string]interface{})
	switch aggression {
	case "low":
		payloads[name] = payloadsLevels.Low
	case "medium":
		payloads[name] = append(payloadsLevels.Low, payloadsLevels.Medium...)
	case "high":
		payloads[name] = append(payloadsLevels.Low, payloadsLevels.Medium...)
		payloads[name] = append(payloads[name].([]interface{}), payloadsLevels.High...)
	default:
		return nil, errors.Errorf("invalid aggression level %s specified for %s", aggression, name)
	}
	return payloads, nil
}

// Iterator is a single instance of an iterator for a generator structure
type Iterator struct {
	Type        AttackType
	position    uint64
	msbIterator int
	total       int
	// totalExact is the number of combinations as an exact count, saturated at
	// the largest uint64 so that it cannot wrap. total is that count clamped to
	// an int, which is what a progress display can show; the iterator stops on
	// totalExact, so a count too large for an int still runs every combination.
	totalExact uint64
	payloads   []*payloadIterator
	// perm, when non-nil, maps the visit position to a shuffled combination
	// index in [0,total). It is set when payloads are iterated in a random
	// order instead of the sequential order of the payload sets, and uses
	// O(1) memory instead of materialising the whole index space.
	perm *randomPermutation
}

// NewIterator creates a new iterator for the payloads generator
func (g *PayloadGenerator) NewIterator() *Iterator {
	var payloads []*payloadIterator

	for name, values := range g.payloads {
		payloads = append(payloads, &payloadIterator{name: name, values: values})
	}
	iterator := &Iterator{
		Type:     g.Type,
		payloads: payloads,
	}
	iterator.totalExact = exactTotal(g.Type, payloads)
	iterator.total = iterator.Total()
	// A random order needs one index per combination, so it is only possible while
	// the count fits an int. Above that the iterator stays sequential: shuffling a
	// clamped subset would leave combinations unreachable and repeat others.
	if g.options != nil && g.options.PayloadRandomOrder && iterator.total > 1 && iterator.totalExact <= uint64(maxInt) {
		iterator.perm = newRandomPermutation(iterator.total)
	}
	return iterator
}

// Reset resets the iterator back to its initial value
func (i *Iterator) Reset() {
	i.position = 0
	i.msbIterator = 0

	for _, payload := range i.payloads {
		payload.resetPosition()
	}
}

// Remaining returns the amount of requests left for the generator.
func (i *Iterator) Remaining() int {
	if i.position >= i.totalExact {
		return 0
	}
	return int(clampTotal(i.totalExact-i.position, uint64(maxInt)))
}

// Total returns the amount of input combinations available, clamped to the
// largest int. A clusterbomb of three 2,100,000-line payloads has more
// combinations than an int can hold, and multiplying into an int wrapped it into
// a wrong number, which on a 32-bit build is a negative one: the iterator then
// stopped before its first combination and the template sent nothing.
func (i *Iterator) Total() int {
	return int(clampTotal(exactTotal(i.Type, i.payloads), uint64(maxInt)))
}

// clampTotal returns total, or limit when total is larger. It takes the limit as
// an argument so the 32-bit bound can be exercised on any build.
func clampTotal(total, limit uint64) uint64 {
	if total > limit {
		return limit
	}
	return total
}

// maxInt is the largest value an int can hold on this build.
const maxInt = int(^uint(0) >> 1)

// exactTotal returns the number of combinations without wrapping, saturating at
// the largest uint64. Multiplication and addition happen in uint64 so that the
// count is the same on a 32-bit build as on a 64-bit one, up to the saturation
// point.
func exactTotal(attackType AttackType, payloads []*payloadIterator) uint64 {
	switch attackType {
	case BatteringRamAttack:
		var total uint64
		for _, p := range payloads {
			size := uint64(len(p.values))
			if total > math.MaxUint64-size {
				return math.MaxUint64
			}
			total += size
		}
		return total
	case PitchForkAttack:
		if len(payloads) == 0 {
			return 0
		}
		total := uint64(len(payloads[0].values))
		for _, p := range payloads {
			if size := uint64(len(p.values)); size < total {
				total = size
			}
		}
		return total
	case ClusterBombAttack:
		// An empty set makes the count zero, and that has to be decided before the
		// product can saturate: the sets arrive in map order, so a saturated result
		// returned first would make the count depend on that order, and a zero-size
		// set with a non-zero count panics on the first combination.
		for _, p := range payloads {
			if len(p.values) == 0 {
				return 0
			}
		}
		total := uint64(1)
		for _, p := range payloads {
			size := uint64(len(p.values))
			if total > math.MaxUint64/size {
				return math.MaxUint64
			}
			total *= size
		}
		return total
	}
	return 0
}

// Value returns the next value for an iterator
func (i *Iterator) Value() (map[string]interface{}, bool) {
	if i.perm != nil {
		return i.randomValue()
	}
	switch i.Type {
	case BatteringRamAttack:
		return i.batteringRamValue()
	case PitchForkAttack:
		return i.pitchforkValue()
	case ClusterBombAttack:
		return i.clusterbombValue()
	default:
		return i.batteringRamValue()
	}
}

// randomValue returns the combination at the next index of the shuffled order.
// It visits every combination exactly once, like the sequential iteration, but
// in a random order.
func (i *Iterator) randomValue() (map[string]interface{}, bool) {
	if i.position >= i.totalExact {
		return nil, false
	}
	values := i.valueAt(i.perm.at(int(i.position)))
	i.position++
	return values, true
}

// valueAt returns the combination of payloads at the given combination index,
// counted the same way Total counts combinations for the attack type.
func (i *Iterator) valueAt(index int) map[string]interface{} {
	switch i.Type {
	case PitchForkAttack:
		values := make(map[string]interface{}, len(i.payloads))
		for _, p := range i.payloads {
			values[p.name] = p.values[index]
		}
		return values
	case ClusterBombAttack:
		values := make(map[string]interface{}, len(i.payloads))
		remaining := index
		for _, p := range i.payloads {
			size := len(p.values)
			values[p.name] = p.values[remaining%size]
			remaining /= size
		}
		return values
	default: // BatteringRamAttack
		values := make(map[string]interface{}, 1)
		for _, p := range i.payloads {
			if index < len(p.values) {
				values[p.name] = p.values[index]
				break
			}
			index -= len(p.values)
		}
		return values
	}
}

// randomPermutation is a pseudo-random permutation of the combination indices
// [0,total). It yields every index exactly once in a shuffled order using O(1)
// memory, so the whole index space is never materialised. The permutation is a
// small Feistel network over the smallest power-of-two domain that covers the
// range, restricted to [0,total) by cycle-walking. It is seeded once per
// iterator, so walking the same positions again (after Reset) replays the same
// order.
type randomPermutation struct {
	total int
	half  uint
	mask  uint64
	key   uint64
}

// newRandomPermutation seeds a permutation of [0,total). The caller guarantees
// total > 1.
func newRandomPermutation(total int) *randomPermutation {
	bits := uint(0)
	for bits < 63 && uint64(1)<<bits < uint64(total) {
		bits++
	}
	if bits%2 != 0 {
		// a balanced Feistel needs an even bit width for its two halves
		bits++
	}
	return &randomPermutation{
		total: total,
		half:  bits / 2,
		mask:  uint64(1)<<(bits/2) - 1,
		key:   rand.Uint64(),
	}
}

// at returns the combination index visited at the given position. As position
// runs over [0,total) the results are a permutation of [0,total).
func (p *randomPermutation) at(position int) int {
	x := uint64(position)
	for {
		x = p.encrypt(x)
		if x < uint64(p.total) {
			return int(x)
		}
	}
}

// encrypt applies the Feistel network, a bijection over the power-of-two
// domain, so every input maps to a distinct output.
func (p *randomPermutation) encrypt(x uint64) uint64 {
	left := x >> p.half & p.mask
	right := x & p.mask
	for round := uint64(0); round < 4; round++ {
		left, right = right, left^(p.round(round, right)&p.mask)
	}
	return left<<p.half | right
}

// round is the Feistel round function: a keyed mix of the round number and the
// right half. Its output quality only affects how shuffled the order looks, not
// that every index is visited once.
func (p *randomPermutation) round(round, right uint64) uint64 {
	h := right ^ (p.key + round*0x9e3779b97f4a7c15)
	h ^= h >> 30
	h *= 0xbf58476d1ce4e5b9
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	h ^= h >> 31
	return h
}

// batteringRamValue returns a list of all payloads for the iterator
func (i *Iterator) batteringRamValue() (map[string]interface{}, bool) {
	values := make(map[string]interface{}, 1)

	currentIndex := i.msbIterator
	payload := i.payloads[currentIndex]
	if !payload.next() {
		i.msbIterator++
		if i.msbIterator == len(i.payloads) {
			return nil, false
		}
		return i.batteringRamValue()
	}
	values[payload.name] = payload.value()
	payload.incrementPosition()
	i.position++
	return values, true
}

// pitchforkValue returns a map of keyword:value pairs in same index
func (i *Iterator) pitchforkValue() (map[string]interface{}, bool) {
	values := make(map[string]interface{}, len(i.payloads))

	for _, p := range i.payloads {
		if !p.next() {
			return nil, false
		}
		values[p.name] = p.value()
		p.incrementPosition()
	}
	i.position++
	return values, true
}

// clusterbombValue returns a combination of all input pairs in key:value format.
func (i *Iterator) clusterbombValue() (map[string]interface{}, bool) {
	if i.position >= i.totalExact {
		return nil, false
	}
	values := make(map[string]interface{}, len(i.payloads))

	// Should we signal the next InputProvider in the slice to increment
	signalNext := false
	first := true
	for index, p := range i.payloads {
		if signalNext {
			p.incrementPosition()
			signalNext = false
		}
		if !p.next() {
			// No more inputs in this input provider
			if index == i.msbIterator {
				// Reset all previous wordlists and increment the msb counter
				i.msbIterator++
				i.clusterbombIteratorReset()
				// Start again
				return i.clusterbombValue()
			}
			p.resetPosition()
			signalNext = true
		}
		values[p.name] = p.value()
		if first {
			p.incrementPosition()
			first = false
		}
	}
	i.position++
	return values, true
}

func (i *Iterator) clusterbombIteratorReset() {
	for index, p := range i.payloads {
		if index < i.msbIterator {
			p.resetPosition()
		}
		if index == i.msbIterator {
			p.incrementPosition()
		}
	}
}

// payloadIterator is a single instance of an iterator for a single payload list.
type payloadIterator struct {
	index  int
	name   string
	values []string
}

// next returns true if there are more values in payload iterator
func (i *payloadIterator) next() bool {
	return i.index < len(i.values)
}

// resetPosition resets the position of the payload iterator
func (i *payloadIterator) resetPosition() {
	i.index = 0
}

// incrementPosition increments the position of the payload iterator
func (i *payloadIterator) incrementPosition() {
	i.index++
}

// value returns the value of the payload at an index
func (i *payloadIterator) value() string {
	return i.values[i.index]
}
