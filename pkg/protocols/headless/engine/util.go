package engine

import (
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/expressions"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/marker"
)

func getExpressions(data string, values map[string]interface{}) []string {
	return expressions.FindExpressions(data, marker.ParenthesisOpen, marker.ParenthesisClose, values)
}
