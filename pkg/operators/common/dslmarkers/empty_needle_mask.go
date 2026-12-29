package dslmarkers

// maskResolvableNames replaces every bare name outside a string literal that the
// data resolves, and that is not a call, with a same-length placeholder the name
// scan skips and no value reader takes for a literal, so offsets stay the same.
func maskResolvableNames(expression string, data map[string]interface{}) string {
	if len(data) == 0 {
		return expression
	}

	literals := findStringLiteralSpans(expression)
	inLiteral := func(index int) bool {
		for _, literal := range literals {
			if index >= literal.start-1 && index <= literal.end {
				return true
			}
		}
		return false
	}

	masked := []byte(expression)
	for index := 0; index < len(masked); {
		if !isIdentifierByte(masked[index]) || inLiteral(index) {
			index++
			continue
		}
		start := index
		for index < len(masked) && isIdentifierByte(masked[index]) {
			index++
		}
		next := index
		for next < len(masked) && isSpaceByte(masked[next]) {
			next++
		}
		if masked[start] >= '0' && masked[start] <= '9' || next < len(masked) && masked[next] == '(' {
			continue
		}
		if _, ok := data[string(masked[start:index])]; !ok {
			continue
		}
		if index-start == 1 {
			masked[start] = '~'
			continue
		}
		masked[start] = '['
		for fill := start + 1; fill < index-1; fill++ {
			masked[fill] = '.'
		}
		masked[index-1] = ']'
	}

	return string(masked)
}
