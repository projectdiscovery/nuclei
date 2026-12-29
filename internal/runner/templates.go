package runner

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/alecthomas/chroma/v2/quick"
	"github.com/logrusorgru/aurora/v4"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/loader"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"

	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
)

// log available templates for verbose (-vv)
func (r *Runner) verboseTemplate(tpl *templates.Template) {
	r.Logger.Print().Msgf("%s\n", templates.TemplateLogMessage(tpl.ID,
		types.ToString(tpl.Info.Name),
		tpl.Info.Authors.ToSlice(),
		tpl.Info.SeverityHolder.Severity))
}

// listedTemplate names its fields like a result event, so a -jsonl listing
// joins with scan results on the same keys.
type listedTemplate struct {
	Template     string     `json:"template,omitempty"`
	TemplateID   string     `json:"template-id"`
	TemplatePath string     `json:"template-path"`
	Info         model.Info `json:"info"`
}

// printListingFailures names the templates a listing could not load. A listing
// returns before the scan summary, so a template dropped while listing would
// otherwise leave no trace. The runner's logger hides a warning at the default
// verbosity, so these print at info level, and under -jsonl they go to stderr
// where every line of stdout still parses as JSON.
func (r *Runner) printListingFailures(store *loader.Store) {
	for _, failure := range store.LoadFailures() {
		if r.options.JSONL {
			fmt.Fprintf(os.Stderr, "[%v] Template not loaded: %v\n", "WRN", failure)
			continue
		}
		r.Logger.Print().Msgf("[%v] Template not loaded: %v", "WRN", failure)
	}
}

func (r *Runner) listAvailableStoreTemplates(store *loader.Store) {
	r.listingHeader("templates")
	r.printListingFailures(store)
	// order templates alphabetically by path
	templates := store.Templates()
	sort.Slice(templates, func(i, j int) bool {
		return templates[i].Path < templates[j].Path
	})

	for _, tpl := range templates {
		if r.options.JSONL && !r.options.TemplateDisplay {
			r.listTemplateJSON(tpl)
			continue
		}
		if hasExtraFlags(r.options) {
			if r.options.TemplateDisplay {
				colorize := !r.options.NoColor
				path := tpl.Path
				tplBody, err := store.ReadTemplateFromURI(path, true)
				if err != nil {
					r.Logger.Error().Msgf("Could not read the template %s: %s", path, err)
					continue
				}
				if colorize {
					path = aurora.Cyan(tpl.Path).String()
					tplBody, err = r.highlightTemplate(&tplBody)
					if err != nil {
						r.Logger.Error().Msgf("Could not highlight the template %s: %s", tpl.Path, err)
						continue
					}
				}
				r.Logger.Print().Msgf("Template: %s\n\n%s", path, tplBody)
			} else {
				r.Logger.Print().Msgf("%s\n", strings.TrimPrefix(tpl.Path, config.DefaultConfig.TemplatesDirectory+string(filepath.Separator)))
			}
		} else {
			r.verboseTemplate(tpl)
		}
	}
}

func (r *Runner) listTemplateJSON(tpl *templates.Template) {
	path, _ := utils.TemplatePathURL(tpl.Path, tpl.ID, "")
	marshalled, err := json.Marshal(listedTemplate{
		Template:     path,
		TemplateID:   tpl.ID,
		TemplatePath: tpl.Path,
		Info:         tpl.Info,
	})
	if err != nil {
		r.Logger.Error().Msgf("Could not marshal the template %s: %s", tpl.Path, err)
		return
	}
	r.Logger.Print().Msgf("%s", marshalled)
}

// listingHeader is skipped for -jsonl, where every line must parse as JSON.
func (r *Runner) listingHeader(what string) {
	if r.options.JSONL {
		return
	}
	r.Logger.Print().Msgf(
		"\nListing available %v nuclei %s for %v",
		config.DefaultConfig.TemplateVersion,
		what,
		config.DefaultConfig.TemplatesDirectory,
	)
}

func (r *Runner) listAvailableTags(tagsMap map[string]int) {
	r.listingHeader("tags")

	type kv struct {
		Key   string `json:"tag"`
		Value int    `json:"count"`
	}
	var tagsList []kv
	for k, v := range tagsMap {
		tagsList = append(tagsList, kv{k, v})
	}
	sort.Slice(tagsList, func(i, j int) bool {
		return tagsList[i].Value > tagsList[j].Value
	})

	for _, tag := range tagsList {
		if r.options.JSONL {
			marshalled, _ := json.Marshal(tag)
			r.Logger.Print().Msgf("%s", string(marshalled))
		} else {
			r.Logger.Print().Msgf("%s (%d)", tag.Key, tag.Value)
		}
	}
}

func (r *Runner) highlightTemplate(body *[]byte) ([]byte, error) {
	var buf bytes.Buffer
	// YAML lexer, true color terminal formatter and monokai style
	err := quick.Highlight(&buf, string(*body), "yaml", "terminal16m", "monokai")
	if err != nil {
		return nil, err
	}

	return buf.Bytes(), nil
}

func hasExtraFlags(options *types.Options) bool {
	return options.Templates != nil || options.Authors != nil ||
		options.Tags != nil || len(options.ExcludeTags) > 3 ||
		options.IncludeTags != nil || options.IncludeIds != nil ||
		options.ExcludeIds != nil || options.IncludeTemplates != nil ||
		options.ExcludedTemplates != nil || options.ExcludeMatchers != nil ||
		options.Severities != nil || options.ExcludeSeverities != nil ||
		options.Protocols != nil || options.ExcludeProtocols != nil ||
		options.IncludeConditions != nil || options.TemplateList
}
