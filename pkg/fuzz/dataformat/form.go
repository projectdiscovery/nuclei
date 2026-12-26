package dataformat

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	mapsutil "github.com/projectdiscovery/utils/maps"
	urlutil "github.com/projectdiscovery/utils/url"
)

// == Handling Duplicate Query Parameters / Form Data ==
// Nuclei supports fuzzing duplicate query parameters by internally normalizing
// them and denormalizing them back when creating request this normalization
// can be leveraged to specify custom fuzzing behaviour in template as well
// if a query like `?foo=bar&foo=baz&foo=fuzzz` is provided, it will be normalized to
// foo_1=bar , foo_2=baz , foo=fuzzz (i.e last value is given original key which is usual behaviour in HTTP and its implementations)
// this way this change does not break any existing rules in template given by keys-regex or keys
// At same time if user wants to specify 2nd or 1st duplicate value in template, they can use foo_1 or foo_2 in keys-regex or keys
// Note: By default all duplicate query parameters are fuzzed

type Form struct{}

var (
	_ DataFormat = &Form{}
)

// NewForm returns a new Form encoder
func NewForm() *Form {
	return &Form{}
}

// IsType returns true if the data is Form encoded
func (f *Form) IsType(data string) bool {
	return false
}

// Encode encodes the data into Form format
//
// Keys recorded as duplicate-parameter aliases by Decode (foo_1, foo_2, ...) are
// folded back into repeated `foo` parameters. Any other key is encoded as is, so
// a real parameter that merely looks like an alias (address_1 next to address)
// keeps its own name.
func (f *Form) Encode(data KV) (string, error) {
	var entries []string
	// An empty value keeps the "=" only when the form it was decoded from wrote
	// one: "b=" stays "b=", and a bare "flag" stays "flag". Writing both as a
	// bare key, or both with an "=", changes a parameter the fuzz rule never
	// touched.
	add := func(name, kvKey string, value any) {
		encodedKey := urlutil.ParamEncode(name)
		encodedValue := urlutil.ParamEncode(fmt.Sprint(value))
		if encodedValue == "" && data.isBareKey(kvKey) {
			entries = append(entries, encodedKey)
			return
		}
		entries = append(entries, encodedKey+"="+encodedValue)
	}
	// group the aliases by the base key they stand in for
	groups := map[string][]duplicateAlias{}
	data.Iterate(func(key string, _ any) bool {
		if alias, ok := data.duplicateAliases[key]; ok {
			alias.key = key
			groups[alias.base] = append(groups[alias.base], alias)
		}
		return true
	})
	for _, aliases := range groups {
		sort.Slice(aliases, func(i, j int) bool { return aliases[i].index < aliases[j].index })
	}

	emitted := map[string]struct{}{}
	// emitGroup writes the duplicate values of base in their original order:
	// every alias by index, followed by the base value itself
	emitGroup := func(base string) {
		if _, done := emitted[base]; done {
			return
		}
		emitted[base] = struct{}{}
		for _, alias := range groups[base] {
			add(base, alias.key, data.Get(alias.key))
		}
		if _, ok := data.Lookup(base); ok {
			add(base, base, data.Get(base))
		}
	}

	data.Iterate(func(key string, value any) bool {
		if alias, ok := data.duplicateAliases[key]; ok {
			emitGroup(alias.base)
			return true
		}
		if _, ok := groups[key]; ok {
			emitGroup(key)
			return true
		}
		add(key, key, value)
		return true
	})

	return strings.Join(entries, "&"), nil
}

// Decode decodes the data from Form format
func (f *Form) Decode(data string) (KV, error) {
	ordered_params := urlutil.NewOrderedParams()
	ordered_params.Merge(data)

	// names already used by the request, an alias must never reuse one of them
	taken := map[string]struct{}{}
	ordered_params.Iterate(func(key string, _ []string) bool {
		taken[key] = struct{}{}
		return true
	})

	// Which occurrences were written without an "=", in the order they were
	// written. OrderedParams keeps a key as it was written, so a bare "%66lag"
	// is recorded under "%66lag", and the values of a repeated parameter keep
	// their order, so the first of them is the one the first alias stands in
	// for.
	bare := map[string][]bool{}
	for _, segment := range strings.Split(data, "&") {
		key := segment
		if eq := strings.Index(segment, "="); eq >= 0 {
			key = segment[:eq]
		}
		bare[key] = append(bare[key], key == segment)
	}
	isBare := func(key string, occurrence int) bool {
		return occurrence < len(bare[key]) && bare[key][occurrence]
	}

	values := mapsutil.NewOrderedMap[string, any]()
	kv := KVOrderedMap(&values)
	ordered_params.Iterate(func(key string, value []string) bool {
		if len(value) == 1 {
			values.Set(key, value[0])
			if isBare(key, 0) {
				kv.setBareKey(key)
			}
		} else {
			// in case of multiple query params in form data
			// last value is considered and previous values are exposed with _1, _2, _3 etc.
			// note that last value will not be included in _1, _2, _3 etc.
			suffix := 0
			for i := 0; i < len(value)-1; i++ {
				var aliasKey string
				for {
					suffix++
					aliasKey = key + "_" + strconv.Itoa(suffix)
					if _, used := taken[aliasKey]; !used {
						break
					}
				}
				taken[aliasKey] = struct{}{}
				values.Set(aliasKey, value[i])
				kv.setDuplicateAlias(aliasKey, key, i)
				if isBare(key, i) {
					kv.setBareKey(aliasKey)
				}
			}
			values.Set(key, value[len(value)-1])
			if isBare(key, len(value)-1) {
				kv.setBareKey(key)
			}
		}
		return true
	})
	return kv, nil
}

// Name returns the name of the encoder
func (f *Form) Name() string {
	return FormDataFormat
}
