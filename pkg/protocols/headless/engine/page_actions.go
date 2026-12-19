package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kitabisa/go-ci"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/expressions"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/render"
	filepathutil "github.com/projectdiscovery/nuclei/v3/pkg/utils/filepath"
	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/input"
	"github.com/projectdiscovery/rod/lib/proto"
	"github.com/projectdiscovery/rod/lib/utils"
	contextutil "github.com/projectdiscovery/utils/context"
	"github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
	folderutil "github.com/projectdiscovery/utils/folder"
	stringsutil "github.com/projectdiscovery/utils/strings"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/segmentio/ksuid"
)

var (
	errinvalidArguments = errkit.New("invalid arguments provided")
	ErrLFAccessDenied   = errkit.New("Use -allow-local-file-access flag to enable local file access")
	// ErrActionExecDeadline is the error returned when allotted time for action execution exceeds
	ErrActionExecDeadline = errkit.New("headless action execution deadline exceeded").SetKind(errkit.ErrKindDeadline).Build()
)

const (
	errCouldNotGetElement  = "could not get element"
	errCouldNotScroll      = "could not scroll into view"
	errElementDidNotAppear = "Element did not appear in the given amount of time"
)

// ExecuteActions executes a list of actions on a page.
func (p *Page) ExecuteActions(input *contextargs.Context, actions []*Action) (outData ActionData, err error) {
	outData = make(ActionData)

	type deferredWaitFunc struct {
		actionIndex int
		run         func() error
	}

	// waitFuncs are function that needs to be executed after navigation
	// typically used for waitEvent
	waitFuncs := make([]deferredWaitFunc, 0)

	// avoid any future panics caused due to go-rod library
	// TODO(dwisiswant0): remove this once we get the RCA.
	defer func() {
		if ci.IsCI() {
			return
		}

		if r := recover(); r != nil {
			err = errkit.Newf("panic on headless action: %v", r)
		}
	}()

	for _, act := range actions {
		executed := true
		actionIndex := len(p.ActionDurations)
		timeStart := time.Now()
		var deferredWaitDuration time.Duration
		switch act.ActionType.ActionType {
		case ActionNavigate:
			err = p.NavigateURL(act, outData)
			if err == nil {
				// if navigation successful trigger all waitFuncs (if any)
				for _, waitFunc := range waitFuncs {
					if waitFunc.run != nil {
						waitStart := time.Now()
						if err := waitFunc.run(); err != nil {
							waitDuration := time.Since(waitStart)
							addActionDuration(p.ActionDurations, waitFunc.actionIndex, waitDuration)
							return nil, errkit.Wrap(err, "error occurred while executing waitFunc")
						}
						waitDuration := time.Since(waitStart)
						addActionDuration(p.ActionDurations, waitFunc.actionIndex, waitDuration)
						deferredWaitDuration += waitDuration
					}
				}

				p.lastActionNavigate = act
			}
		case ActionScript:
			err = p.RunScript(act, outData)
		case ActionClick:
			err = p.ClickElement(act, outData)
		case ActionRightClick:
			err = p.RightClickElement(act, outData)
		case ActionTextInput:
			err = p.InputElement(act, outData)
		case ActionScreenshot:
			err = p.Screenshot(act, outData)
		case ActionTimeInput:
			err = p.TimeInputElement(act, outData)
		case ActionSelectInput:
			err = p.SelectInputElement(act, outData)
		case ActionWaitDOM:
			event := proto.PageLifecycleEventNameDOMContentLoaded
			err = p.WaitPageLifecycleEvent(act, outData, event)
		case ActionWaitFCP:
			event := proto.PageLifecycleEventNameFirstContentfulPaint
			err = p.WaitPageLifecycleEvent(act, outData, event)
		case ActionWaitFMP:
			event := proto.PageLifecycleEventNameFirstMeaningfulPaint
			err = p.WaitPageLifecycleEvent(act, outData, event)
		case ActionWaitIdle:
			event := proto.PageLifecycleEventNameNetworkIdle
			err = p.WaitPageLifecycleEvent(act, outData, event)
		case ActionWaitLoad:
			event := proto.PageLifecycleEventNameLoad
			err = p.WaitPageLifecycleEvent(act, outData, event)
		case ActionWaitStable:
			err = p.WaitStable(act, outData)
		// NOTE(dwisiswant0): Mapping `ActionWaitLoad` to `Page.WaitStable`,
		// just in case waiting for the `proto.PageLifecycleEventNameLoad` event
		// doesn't meet expectations.
		// case ActionWaitLoad, ActionWaitStable:
		// 	err = p.WaitStable(act, outData)
		case ActionGetResource:
			err = p.GetResource(act, outData)
		case ActionExtract:
			err = p.ExtractElement(act, outData)
		case ActionWaitEvent:
			var waitFunc func() error
			waitFunc, err = p.WaitEvent(act, outData)
			if waitFunc != nil {
				waitFuncs = append(waitFuncs, deferredWaitFunc{actionIndex: actionIndex, run: waitFunc})
			}
		case ActionWaitDialog:
			err = p.HandleDialog(act, outData)
		case ActionFilesInput:
			// Use the same canonical predicate used by the screenshot action
			// rather than reading Options.AllowLocalFileAccess directly so the
			// two file-touching actions cannot disagree about whether LFA is
			// enabled (e.g. when callers use protocolstate.SetLfaAllowed
			// without also flipping the field on Options).
			if protocolstate.IsLfaAllowed(p.options.Options) {
				err = p.FilesInput(act, outData)
			} else {
				err = ErrLFAccessDenied
			}
		case ActionAddHeader:
			err = p.ActionAddHeader(act, outData)
		case ActionSetHeader:
			err = p.ActionSetHeader(act, outData)
		case ActionDeleteHeader:
			err = p.ActionDeleteHeader(act, outData)
		case ActionSetBody:
			err = p.ActionSetBody(act, outData)
		case ActionSetMethod:
			err = p.ActionSetMethod(act, outData)
		case ActionKeyboard:
			err = p.KeyboardAction(act, outData)
		case ActionDebug:
			err = p.DebugAction(act, outData)
		case ActionSleep:
			err = p.SleepAction(act, outData)
		case ActionWaitVisible:
			err = p.WaitVisible(act, outData)
		default:
			executed = false
		}
		if err != nil {
			return nil, errors.Wrap(err, "error occurred executing action")
		}
		if executed {
			p.ActionDurations = append(p.ActionDurations, max(time.Since(timeStart)-deferredWaitDuration, 0))
		}
	}
	return outData, nil
}

func addActionDuration(durations []time.Duration, index int, duration time.Duration) {
	if index >= 0 && index < len(durations) {
		durations[index] += duration
	}
}

type rule struct {
	*sync.Once
	Action ActionType
	Part   string
	Args   map[string]string
}

// WaitVisible waits until an element appears.
func (p *Page) WaitVisible(act *Action, out ActionData) error {
	timeout, err := getTimeout(p, act)
	if err != nil {
		return errors.Wrap(err, "Wrong timeout given")
	}

	pollTime, err := getTimeParameter(p, act, "pollTime", 100, time.Millisecond)
	if err != nil {
		return errors.Wrap(err, "Wrong polling time given")
	}

	lookupPage := p.Sleeper(pollTime, timeout).Timeout(timeout)
	element, _, err := p.pageElementBy(lookupPage.Page(), act)
	if err != nil {
		return errors.Wrap(err, errElementDidNotAppear)
	}

	if element != nil {
		if err := element.WaitVisible(); err != nil {
			return errors.Wrap(err, errElementDidNotAppear)
		}
	} else {
		return errors.New(errElementDidNotAppear)
	}

	return nil
}

func (p *Page) Sleeper(pollTimeout, timeout time.Duration) *Page {
	p.mutex.RLock()
	page := *p
	p.mutex.RUnlock()
	page.page = page.Page().Sleeper(func() utils.Sleeper {
		return createBackOffSleeper(pollTimeout, timeout)
	})
	return &page
}

func (p *Page) Timeout(timeout time.Duration) *Page {
	p.mutex.RLock()
	page := *p
	p.mutex.RUnlock()
	page.page = page.Page().Timeout(timeout)
	return &page
}

func createBackOffSleeper(pollTimeout, timeout time.Duration) utils.Sleeper {
	backoffSleeper := utils.BackoffSleeper(pollTimeout, timeout, func(duration time.Duration) time.Duration {
		return duration
	})

	return func(ctx context.Context) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		return backoffSleeper(ctx)
	}
}

func getNavigationFunc(p *Page, act *Action, event proto.PageLifecycleEventName) (func(), error) {
	dur, err := getTimeout(p, act)
	if err != nil {
		return nil, errors.Wrap(err, "Wrong timeout given")
	}

	fn := p.page.Timeout(dur).WaitNavigation(event)

	return fn, nil
}

func getTimeout(p *Page, act *Action) (time.Duration, error) {
	return getTimeParameter(p, act, "timeout", 5, time.Second)
}

// getTimeParameter returns a time parameter from an action. It first tries to
// get the parameter as an integer, then as a time.Duration, and finally falls
// back to the default value (multiplied by the unit).
func getTimeParameter(p *Page, act *Action, argName string, defaultValue, unit time.Duration) (time.Duration, error) {
	argValue, err := p.getActionArg(act, argName)
	if err != nil {
		return time.Duration(0), err
	}

	convertedValue, err := strconv.Atoi(argValue)
	if err == nil {
		return time.Duration(convertedValue) * unit, nil
	}

	// fallback to time.ParseDuration
	parsedTimeValue, err := time.ParseDuration(argValue)
	if err == nil {
		return parsedTimeValue, nil
	}

	return defaultValue * unit, nil
}

// ActionAddHeader executes a AddHeader action.
func (p *Page) ActionAddHeader(act *Action, out ActionData) error {
	args := make(map[string]string)

	part, err := p.getActionArg(act, "part")
	if err != nil {
		return err
	}

	args["key"], err = p.getActionArg(act, "key")
	if err != nil {
		return err
	}

	args["value"], err = p.getActionArg(act, "value")
	if err != nil {
		return err
	}

	p.appendRule(rule{
		Action: ActionAddHeader,
		Part:   part,
		Args:   args,
	})

	return nil
}

// ActionSetHeader executes a SetHeader action.
func (p *Page) ActionSetHeader(act *Action, out ActionData) error {
	args := make(map[string]string)

	part, err := p.getActionArg(act, "part")
	if err != nil {
		return err
	}

	args["key"], err = p.getActionArg(act, "key")
	if err != nil {
		return err
	}

	args["value"], err = p.getActionArg(act, "value")
	if err != nil {
		return err
	}

	p.appendRule(rule{
		Action: ActionSetHeader,
		Part:   part,
		Args:   args,
	})

	return nil
}

// ActionDeleteHeader executes a DeleteHeader action.
func (p *Page) ActionDeleteHeader(act *Action, out ActionData) error {
	args := make(map[string]string)

	part, err := p.getActionArg(act, "part")
	if err != nil {
		return err
	}

	args["key"], err = p.getActionArg(act, "key")
	if err != nil {
		return err
	}

	p.appendRule(rule{
		Action: ActionDeleteHeader,
		Part:   part,
		Args:   args,
	})

	return nil
}

// ActionSetBody executes a SetBody action.
func (p *Page) ActionSetBody(act *Action, out ActionData) error {
	args := make(map[string]string)

	part, err := p.getActionArg(act, "part")
	if err != nil {
		return err
	}

	args["body"], err = p.getActionArg(act, "body")
	if err != nil {
		return err
	}

	p.appendRule(rule{
		Action: ActionSetBody,
		Part:   part,
		Args:   args,
	})

	return nil
}

// ActionSetMethod executes an SetMethod action.
func (p *Page) ActionSetMethod(act *Action, out ActionData) error {
	args := make(map[string]string)

	part, err := p.getActionArg(act, "part")
	if err != nil {
		return err
	}

	args["method"], err = p.getActionArg(act, "method")
	if err != nil {
		return err
	}

	p.appendRule(rule{
		Action: ActionSetMethod,
		Part:   part,
		Args:   args,
		Once:   &sync.Once{},
	})

	return nil
}

// NavigateURL executes an ActionLoadURL actions loading a URL for the page.
func (p *Page) NavigateURL(action *Action, out ActionData) error {
	url, err := p.getActionArg(action, "url")
	if err != nil {
		return err
	}

	if url == "" {
		return errinvalidArguments
	}

	parsedURL, err := urlutil.ParseURL(url, true)
	if err != nil {
		return errkit.Newf("failed to parse url %v while creating http request", url)
	}

	mergeNavigateParams(parsedURL, p.inputURL)

	p.prepareAuthForNavigation(parsedURL)
	historyStart := p.historyLen()
	if err := p.page.Navigate(parsedURL.String()); err != nil {
		return errkit.Wrapf(err, "could not navigate to url %s", parsedURL.String())
	}
	if err := p.emptyErrorNavigation(historyStart); err != nil {
		return errkit.Wrapf(err, "could not navigate to url %s", parsedURL.String())
	}

	p.updateLastNavigatedURL()

	return nil
}

// mergeNavigateParams merges the target's query parameters ahead of the
// template action's, so on a duplicate name the target's value comes first,
// matching the HTTP protocol's request builder (build_request.go), which also
// gives first preference to target params. The input URL's parameters are
// cloned, never mutated, since the input URL is shared across the page's
// actions.
func mergeNavigateParams(actionURL, inputURL *urlutil.URL) {
	finalparams := inputURL.Params.Clone()
	finalparams.Merge(actionURL.Params.Encode())
	actionURL.Params = finalparams
}

// RunScript runs a script on the loaded page
func (p *Page) RunScript(act *Action, out ActionData) error {
	code, err := p.getActionArg(act, "code")
	if err != nil {
		return err
	}

	if code == "" {
		return errinvalidArguments
	}

	hook, err := p.getActionArg(act, "hook")
	if err != nil {
		return err
	}

	if hook == "true" {
		if _, err := p.page.EvalOnNewDocument(code); err != nil {
			return err
		}
	}

	data, err := p.page.Eval(code)
	if err != nil {
		return err
	}

	if data != nil && act.Name != "" {
		out[act.Name] = data.Value.String()
	}

	return nil
}

// ClickElement executes click actions for an element.
func (p *Page) ClickElement(act *Action, out ActionData) error {
	element, _, err := p.pageElementBy(p.page, act)
	if err != nil {
		return errors.Wrap(err, errCouldNotGetElement)
	}
	if err = element.ScrollIntoView(); err != nil {
		return errors.Wrap(err, errCouldNotScroll)
	}

	// If the click triggers a main-frame navigation (such as a form submit or
	// link), wait for the new document to finish loading so subsequent actions
	// and matchers see the post-navigation DOM consistently across browsers.
	navStarted := make(chan struct{})
	navStopped := make(chan struct{})
	var startOnce, stopOnce sync.Once
	watchPage, cancelWatch := p.page.WithCancel()
	wait := watchPage.EachEvent(func(e *proto.PageFrameStartedLoading) {
		if e.FrameID == p.page.FrameID {
			startOnce.Do(func() { close(navStarted) })
		}
	}, func(e *proto.PageFrameStoppedLoading) bool {
		if e.FrameID != p.page.FrameID {
			return false
		}
		select {
		case <-navStarted:
			stopOnce.Do(func() { close(navStopped) })
			return true
		default:
			return false
		}
	})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		wait()
	}()
	defer func() {
		cancelWatch()
		<-watchDone
	}()

	if err = element.Click(proto.InputMouseButtonLeft, 1); err != nil {
		return errors.Wrap(err, "could not click element")
	}

	pageCtx := p.page.GetContext()
	timer := time.NewTimer(150 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-navStarted:
		select {
		case <-navStopped:
		case <-pageCtx.Done():
		}
	case <-timer.C:
	case <-pageCtx.Done():
	}
	return nil
}

// KeyboardAction executes a keyboard action on the page.
func (p *Page) KeyboardAction(act *Action, out ActionData) error {
	keys, err := p.getActionArg(act, "keys")
	if err != nil {
		return err
	}

	return p.page.Keyboard.Type([]input.Key(keys)...)
}

// RightClickElement executes right click actions for an element.
func (p *Page) RightClickElement(act *Action, out ActionData) error {
	element, _, err := p.pageElementBy(p.page, act)
	if err != nil {
		return errors.Wrap(err, errCouldNotGetElement)
	}
	if err = element.ScrollIntoView(); err != nil {
		return errors.Wrap(err, errCouldNotScroll)
	}
	if err = element.Click(proto.InputMouseButtonRight, 1); err != nil {
		return errors.Wrap(err, "could not right click element")
	}
	return nil
}

// maxScreenshotsPerPage and maxScreenshotSize bound the disk space that the
// screenshots of one page can use when local file access is off.
const (
	maxScreenshotsPerPage = 10
	maxScreenshotSize     = 10 * 1024 * 1024
)

// Screenshot executes screenshot action on a page
func (p *Page) Screenshot(act *Action, out ActionData) error {
	to, err := p.getActionArg(act, "to")
	if err != nil {
		return err
	}

	generatedName := to == ""
	if generatedName {
		to = ksuid.New().String()
		if act.Name != "" {
			out[act.Name] = to
		}
	}

	lfaAllowed := protocolstate.IsLfaAllowed(p.options.Options)
	if !lfaAllowed {
		if p.screenshots >= maxScreenshotsPerPage {
			return errkit.Newf("screenshot limit of %d per page reached, use -allow-local-file-access flag to remove it", maxScreenshotsPerPage)
		}
		p.screenshots++
	}

	var filePath string
	if lfaAllowed {
		filePath, err = fileutil.CleanPath(to)
		if err != nil {
			return errkit.Newf("could not clean output screenshot path %s", to)
		}
		if !strings.HasSuffix(filePath, ".png") {
			filePath += ".png"
		}
	} else {
		if err := p.isScreenshotPathAllowed(to); err != nil {
			return err
		}
		// Without local file access the template only names a file inside a
		// directory that nuclei creates, so it cannot choose where files land.
		baseDir, err := p.instance.browser.getScreenshotDir()
		if err != nil {
			return errkit.Wrap(err, "could not create screenshot directory")
		}
		filePath = filepath.Join(baseDir, filepath.Clean(to))
		// Add .png before the containment check, so that a name such as "."
		// cannot turn into a sibling of the directory.
		if !strings.HasSuffix(filePath, ".png") {
			filePath += ".png"
		}
		if !isScreenshotPathWithinDirectory(filePath, baseDir) {
			return ErrLFAccessDenied
		}
	}

	var data []byte

	fullpage, err := p.getActionArg(act, "fullpage")
	if err != nil {
		return err
	}

	if fullpage == "true" {
		data, err = p.page.Screenshot(true, &proto.PageCaptureScreenshot{})
	} else {
		data, err = p.page.Screenshot(false, &proto.PageCaptureScreenshot{})
	}
	if err != nil {
		return errors.Wrap(err, "could not take screenshot")
	}
	if !lfaAllowed && len(data) > maxScreenshotSize {
		return errkit.Newf("screenshot of %d bytes is over the limit of %d bytes, use -allow-local-file-access flag to remove it", len(data), maxScreenshotSize)
	}

	mkdir, err := p.getActionArg(act, "mkdir")
	if err != nil {
		return err
	}

	// edgecase create directory if mkdir=true and path contains directory
	if mkdir == "true" && stringsutil.ContainsAny(filePath, folderutil.UnixPathSeparator, folderutil.WindowsPathSeparator) {
		// creates new directory if needed based on the final filePath
		// TODO: replace all permission bits with fileutil constants (https://github.com/projectdiscovery/utils/issues/113)
		if err := os.MkdirAll(filepath.Dir(filePath), 0700); err != nil {
			return errkit.Wrap(err, "failed to create directory while writing screenshot")
		}
	}

	if fileutil.FileExists(filePath) {
		// return custom error as overwriting files is not supported
		return errkit.Newf("failed to write screenshot, file %v already exists", filePath)
	}
	err = os.WriteFile(filePath, data, 0540)
	if err != nil {
		return errors.Wrap(err, "could not write screenshot")
	}
	// The generated name alone does not locate a file inside the screenshot directory.
	if generatedName && act.Name != "" && !lfaAllowed {
		out[act.Name] = filePath
	}
	gologger.Info().Msgf("Screenshot successfully saved at %v\n", filePath)
	return nil
}

// isScreenshotPathAllowed checks the path a template gives for a screenshot.
// Without local file access it must be relative and must not contain "..".
func (p *Page) isScreenshotPathAllowed(to string) error {
	if protocolstate.IsLfaAllowed(p.options.Options) {
		return nil
	}

	if filepath.IsAbs(to) || filepath.VolumeName(to) != "" || strings.HasPrefix(to, "/") || strings.HasPrefix(to, `\`) {
		return ErrLFAccessDenied
	}
	for _, part := range strings.FieldsFunc(to, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return ErrLFAccessDenied
		}
	}
	return nil
}

func isScreenshotPathWithinDirectory(to, cwd string) bool {
	if !filepathutil.IsPathWithinDirectory(to, cwd) {
		return false
	}

	existingParent := filepath.Dir(to)
	for {
		if _, err := os.Stat(existingParent); err == nil {
			return filepathutil.IsPathWithinDirectory(existingParent, cwd)
		} else if !os.IsNotExist(err) {
			return false
		}

		parent := filepath.Dir(existingParent)
		if parent == existingParent {
			return false
		}
		existingParent = parent
	}
}

// InputElement executes input element actions for an element.
func (p *Page) InputElement(act *Action, out ActionData) error {
	value, err := p.getActionArg(act, "value")
	if err != nil {
		return err
	}
	if value == "" {
		return errinvalidArguments
	}
	element, _, err := p.pageElementBy(p.page, act)
	if err != nil {
		return errors.Wrap(err, errCouldNotGetElement)
	}
	if err = element.ScrollIntoView(); err != nil {
		return errors.Wrap(err, errCouldNotScroll)
	}
	if err = element.Input(value); err != nil {
		return errors.Wrap(err, "could not input element")
	}
	return nil
}

// TimeInputElement executes time input on an element
func (p *Page) TimeInputElement(act *Action, out ActionData) error {
	value, err := p.getActionArg(act, "value")
	if err != nil {
		return err
	}
	if value == "" {
		return errinvalidArguments
	}
	element, _, err := p.pageElementBy(p.page, act)
	if err != nil {
		return errors.Wrap(err, errCouldNotGetElement)
	}
	if err = element.ScrollIntoView(); err != nil {
		return errors.Wrap(err, errCouldNotScroll)
	}
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return errors.Wrap(err, "could not parse time")
	}
	if err := element.InputTime(t); err != nil {
		return errors.Wrap(err, "could not input element")
	}
	return nil
}

// SelectInputElement executes select input statement action on a element
func (p *Page) SelectInputElement(act *Action, out ActionData) error {
	value, err := p.getActionArg(act, "value")
	if err != nil {
		return err
	}
	if value == "" {
		return errinvalidArguments
	}
	element, selector, err := p.pageElementBy(p.page, act)
	if err != nil {
		return errors.Wrap(err, errCouldNotGetElement)
	}
	if err = element.ScrollIntoView(); err != nil {
		return errors.Wrap(err, errCouldNotScroll)
	}

	var selectedBool bool

	selected, err := p.getActionArg(act, "selected")
	if err != nil {
		return err
	}

	if selected == "true" {
		selectedBool = true
	}

	if selector == nil {
		resolved, err := p.getActionArg(act, "selector")
		if err != nil {
			return err
		}
		selector = &resolved
	}

	if err := element.Select([]string{value}, selectedBool, selectorBy(*selector)); err != nil {
		return errors.Wrap(err, "could not select input")
	}

	return nil
}

// WaitPageLifecycleEvent waits for specified page lifecycle event name
func (p *Page) WaitPageLifecycleEvent(act *Action, out ActionData, event proto.PageLifecycleEventName) error {
	if event == proto.PageLifecycleEventNameLoad {
		dur, err := getTimeout(p, act)
		if err != nil {
			return err
		}
		if err := p.page.Timeout(dur).WaitLoad(); err != nil {
			return err
		}
		p.updateLastNavigatedURL()
		return nil
	}

	fn, err := getNavigationFunc(p, act, event)
	if err != nil {
		return err
	}

	fn()

	// log the navigated request (even if it is a redirect)
	p.updateLastNavigatedURL()

	return nil
}

// WaitStable waits until the page is stable
func (p *Page) WaitStable(act *Action, out ActionData) error {
	dur := time.Second // default stable page duration: 1s

	timeout, err := getTimeout(p, act)
	if err != nil {
		return errors.Wrap(err, "Wrong timeout given")
	}

	argDur := act.Data["duration"]
	if argDur != "" {
		dur, err = time.ParseDuration(argDur)
		if err != nil {
			dur = time.Second
		}
	}

	if err := p.page.Timeout(timeout).WaitStable(dur); err != nil {
		return err
	}

	// log the navigated request (even if it is a redirect)
	p.updateLastNavigatedURL()

	return nil
}

// GetResource gets a resource from an element from page.
func (p *Page) GetResource(act *Action, out ActionData) error {
	element, _, err := p.pageElementBy(p.page, act)
	if err != nil {
		return errors.Wrap(err, errCouldNotGetElement)
	}
	resource, err := element.Resource()
	if err != nil {
		return errors.Wrap(err, "could not get src for element")
	}
	if act.Name != "" {
		out[act.Name] = string(resource)
	}
	return nil
}

// FilesInput acts with a file input element on page
func (p *Page) FilesInput(act *Action, out ActionData) error {
	element, _, err := p.pageElementBy(p.page, act)
	if err != nil {
		return errors.Wrap(err, errCouldNotGetElement)
	}

	if err = element.ScrollIntoView(); err != nil {
		return errors.Wrap(err, errCouldNotScroll)
	}

	value, err := p.getActionArg(act, "value")
	if err != nil {
		return err
	}
	filesPaths := strings.Split(value, ",")

	if err := element.SetFiles(filesPaths); err != nil {
		return errors.Wrap(err, "could not set files")
	}

	return nil
}

// ExtractElement extracts from an element on the page.
func (p *Page) ExtractElement(act *Action, out ActionData) error {
	element, _, err := p.pageElementBy(p.page, act)
	if err != nil {
		return errors.Wrap(err, errCouldNotGetElement)
	}

	if err = element.ScrollIntoView(); err != nil {
		return errors.Wrap(err, errCouldNotScroll)
	}

	target, err := p.getActionArg(act, "target")
	if err != nil {
		return err
	}

	switch target {
	case "attribute":
		attribute, err := p.getActionArg(act, "attribute")
		if err != nil {
			return err
		}

		if attribute == "" {
			return errors.New("attribute can't be empty")
		}

		attrValue, err := element.Attribute(attribute)
		if err != nil {
			return errors.Wrap(err, "could not get attribute")
		}

		if act.Name != "" {
			var value string
			if attrValue != nil {
				value = *attrValue
			}
			out[act.Name] = value
		}
	default:
		text, err := element.Text()
		if err != nil {
			return errors.Wrap(err, "could not get element text node")
		}

		if act.Name != "" {
			out[act.Name] = text
		}
	}
	return nil
}

// WaitEvent waits for an event to happen on the page.
func (p *Page) WaitEvent(act *Action, out ActionData) (func() error, error) {
	event, err := p.getActionArg(act, "event")
	if err != nil {
		return nil, err
	}

	if event == "" {
		return nil, errors.New("event not recognized")
	}

	var waitEvent proto.Event

	gotType := proto.GetType(event)
	if gotType == nil {
		return nil, errkit.Newf("event %q does not exist", event)
	}

	tmp, ok := reflect.New(gotType).Interface().(proto.Event)
	if !ok {
		return nil, errkit.Newf("event %q is not a page event", event)
	}

	waitEvent = tmp

	// allow user to specify max-duration for wait-event
	maxDuration, err := getTimeParameter(p, act, "max-duration", 5, time.Second)
	if err != nil {
		return nil, err
	}

	// subscribe now: the wait runs after the next navigation, and a fast page
	// can fire the event during that navigation, before a later subscription
	wait := p.page.WaitEvent(waitEvent)
	waitFunc := func() error {
		ctx, cancel := context.WithTimeoutCause(context.Background(), maxDuration, ErrActionExecDeadline)
		defer cancel()

		return contextutil.ExecFunc(ctx, wait)
	}

	return waitFunc, nil
}

// HandleDialog handles JavaScript dialog (alert, confirm, prompt, or onbeforeunload).
func (p *Page) HandleDialog(act *Action, out ActionData) error {
	maxDuration, err := getTimeParameter(p, act, "max-duration", 10, time.Second)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), maxDuration)
	defer cancel()

	wait, handle := p.page.HandleDialog()
	fn := func() (*proto.PageJavascriptDialogOpening, error) {
		dialog := wait()
		err := handle(&proto.PageHandleJavaScriptDialog{
			Accept:     true,
			PromptText: "",
		})

		return dialog, err
	}

	dialog, err := contextutil.ExecFuncWithTwoReturns(ctx, fn)
	if err == nil && act.Name != "" {
		out[act.Name] = true
		out[act.Name+"_type"] = string(dialog.Type)
		out[act.Name+"_message"] = dialog.Message
	}

	return nil
}

// pageElementBy returns a page element from a variety of inputs.
//
// Supported values for by: r -> selector & regex, x -> xpath, js -> eval js,
// search => query, default ("") => selector.
func (p *Page) pageElementBy(page *rod.Page, action *Action) (*rod.Element, *string, error) {
	by, err := p.getActionArg(action, "by")
	if err != nil {
		return nil, nil, err
	}

	switch by {
	case "r", "regex":
		selector, err := p.getActionArg(action, "selector")
		if err != nil {
			return nil, nil, err
		}
		regex, err := p.getActionArg(action, "regex")
		if err != nil {
			return nil, nil, err
		}
		element, err := page.ElementR(selector, regex)
		return element, &selector, err
	case "x", "xpath":
		xpath, err := p.getActionArg(action, "xpath")
		if err != nil {
			return nil, nil, err
		}
		element, err := page.ElementX(xpath)
		return element, nil, err
	case "js":
		js, err := p.getActionArg(action, "js")
		if err != nil {
			return nil, nil, err
		}
		element, err := page.ElementByJS(&rod.EvalOptions{JS: js})
		return element, nil, err
	case "search":
		query, err := p.getActionArg(action, "query")
		if err != nil {
			return nil, nil, err
		}
		elms, err := page.Search(query)
		if err != nil {
			return nil, nil, err
		}
		if elms.First != nil {
			return elms.First, nil, nil
		}
		return nil, nil, errors.New("no such element")
	default:
		selector, err := p.getActionArg(action, "selector")
		if err != nil {
			return nil, nil, err
		}
		element, err := page.Element(selector)
		return element, &selector, err
	}
}

// DebugAction enables debug action on a page.
func (p *Page) DebugAction(act *Action, out ActionData) error {
	p.instance.browser.engine.SlowMotion(5 * time.Second)
	p.instance.browser.engine.Trace(true)
	return nil
}

// SleepAction sleeps on the page for a specified duration
func (p *Page) SleepAction(act *Action, out ActionData) error {
	duration, err := getTimeParameter(p, act, "duration", 5, time.Second)
	if err != nil {
		return err
	}

	// the page context ends with the scan context and the page timeout, so
	// a long sleep does not hold the worker after either of them
	return sleepContext(p.page.GetContext(), duration)
}

// sleepContext waits for duration, or returns the error of ctx when it ends first.
func sleepContext(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// selectorBy returns a selector from a representation.
func selectorBy(selector string) rod.SelectorType {
	switch selector {
	case "r":
		return rod.SelectorTypeRegex
	case "css":
		return rod.SelectorTypeCSSSector
	case "regex":
		return rod.SelectorTypeRegex
	default:
		return rod.SelectorTypeText
	}
}

func (p *Page) getActionArg(action *Action, arg string) (string, error) {
	var err error

	argValue := action.GetArg(arg)

	prepared, err := render.ReplaceInteractshMarkers(argValue, p.instance.interactsh, nil)
	if err != nil {
		return "", fmt.Errorf("could not replace interactsh marker for argument %q: %w", arg, err)
	}
	argValue = prepared.Text

	exprs := getExpressions(argValue, p.variables)

	err = expressions.ContainsUnresolvedVariables(exprs...)
	if err != nil {
		return "", errkit.Wrapf(err, "argument %q, value: %q", arg, argValue)
	}

	var evalCtx *dsl.EvalContext
	if p.options != nil {
		evalCtx = p.options.EvalContext
		if evalCtx == nil && p.options.Options != nil {
			evalCtx = &dsl.EvalContext{Options: p.options.Options}
		}
	}
	result, err := render.Render(render.Input{
		EvalContext:  evalCtx,
		Text:         argValue,
		Values:       p.variables,
		InteractURLs: prepared.InteractURLs,
	})
	if err != nil {
		return "", fmt.Errorf("could not get value for argument %q: %s", arg, err)
	}
	p.addInteractshURL(result.InteractURLs...)

	return result.Text, nil
}
