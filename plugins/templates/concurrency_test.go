package templates

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/dpup/prefab"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The race detector is not available everywhere these tests run, so they are
// written to fail without it: every render checks its whole output, and the
// renders overlap with whatever replaces the template set.

const (
	stressTemplates  = 8
	stressGoroutines = 16
	stressRenders    = 40
)

// stressFiles returns template files that each produce a long, distinctive
// output, and share a {{define}} block so that html/template has cross
// template state to escape.
func stressFiles() map[string]string {
	files := map[string]string{
		"shared.tmpl": `{{define "footer"}}<footer data-n="{{.Data.N}}">{{.Config.name}}</footer>{{end}}`,
	}
	for i := range stressTemplates {
		files[fmt.Sprintf("page%d.tmpl", i)] = fmt.Sprintf(
			`<h1>page%d</h1>{{range .Data.Items}}<p title="{{.}}">%d:{{.}}</p>{{end}}{{template "footer" .}}`, i, i)
	}
	return files
}

type stressData struct {
	N     int
	Items []string
}

func stressInput(i, n int) (data stressData, want string) {
	data = stressData{N: n, Items: make([]string, 50)}
	var b strings.Builder
	fmt.Fprintf(&b, "<h1>page%d</h1>", i)
	for j := range data.Items {
		data.Items[j] = fmt.Sprintf("<%d-%d>", n, j)
		esc := fmt.Sprintf("&lt;%d-%d&gt;", n, j)
		fmt.Fprintf(&b, `<p title="%s">%d:%s</p>`, esc, i, esc)
	}
	fmt.Fprintf(&b, `<footer data-n="%d">Test App</footer>`, n)
	return data, b.String()
}

// renderStress renders every stress template from many goroutines, calling
// during (if set) in a loop on another goroutine until they finish, and fails
// the test unless every output is exactly right.
func renderStress(t *testing.T, p *TemplatePlugin, during func()) {
	t.Helper()
	var (
		renders, background sync.WaitGroup
		failures            atomic.Int64
		mu                  sync.Mutex
		problems            []string
	)
	start := make(chan struct{})
	done := make(chan struct{})
	for g := range stressGoroutines {
		renders.Go(func() {
			<-start
			for r := range stressRenders {
				i := (g + r) % stressTemplates
				data, want := stressInput(i, g*1000+r)
				got, err := p.Render(t.Context(), fmt.Sprintf("page%d.tmpl", i), data)
				if err == nil && got == want {
					continue
				}
				if failures.Add(1) <= 3 {
					mu.Lock()
					problems = append(problems, fmt.Sprintf("page%d: err=%v, got %d bytes, want %d", i, err, len(got), len(want)))
					mu.Unlock()
				}
			}
		})
	}
	if during != nil {
		background.Go(func() {
			<-start
			for {
				select {
				case <-done:
					return
				default:
					during()
				}
			}
		})
	}
	close(start)
	renders.Wait()
	close(done)
	background.Wait()
	assert.Zero(t, failures.Load(), "renders with an error or wrong output: %v", problems)
}

func stressPlugin(t *testing.T, alwaysParse bool) (p *TemplatePlugin, dir string) {
	t.Helper()
	setSecrets(t)
	dir = writeTemplates(t, stressFiles())
	setConfig(t, map[string]any{"templates.dirs": []string{dir}, "templates.alwaysParse": alwaysParse})
	p = Plugin()
	captureNotices(p)
	require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))
	return p, dir
}

// The finding: with alwaysParse every Render rebuilt the one shared template
// set while other goroutines executed it.
func TestConcurrentRender_AlwaysParse(t *testing.T) {
	p, _ := stressPlugin(t, true)
	renderStress(t, p, nil)
}

// Load replaces the template set while renders are in flight, in both modes.
func TestConcurrentRender_WithLoad(t *testing.T) {
	for _, alwaysParse := range []bool{true, false} {
		t.Run(fmt.Sprintf("alwaysParse=%v", alwaysParse), func(t *testing.T) {
			p, _ := stressPlugin(t, alwaysParse)
			extra := writeTemplates(t, map[string]string{"extra.tmpl": `extra {{.Data}}`})
			var loads, loadErrs atomic.Int64
			renderStress(t, p, func() {
				// Each Load adds a directory, so keep the number bounded.
				if loads.Add(1) > 25 {
					return
				}
				if err := p.Load([]string{extra}); err != nil {
					loadErrs.Add(1)
				}
			})
			assert.Zero(t, loadErrs.Load(), "Load failed while templates were being rendered")
			require.NoError(t, p.Load([]string{extra}))
			out, err := p.Render(t.Context(), "extra.tmpl", "x")
			require.NoError(t, err)
			assert.Equal(t, "extra x", out)
		})
	}
}

// Many goroutines execute a set that has never been executed: html/template
// escapes a template on first use.
func TestConcurrentRender_FirstExecution(t *testing.T) {
	for range 10 {
		p, _ := stressPlugin(t, false)
		renderStress(t, p, nil)
	}
}

// With alwaysParse a template file may change at any moment. A render sees the
// old file or the new one, never a mixture and never another render's set.
func TestConcurrentRender_AlwaysParseWhileFilesChange(t *testing.T) {
	p, dir := stressPlugin(t, true)
	versions := []string{
		`{{define "banner"}}<b>one {{.Data}}</b>{{end}}` + strings.Repeat("<i>1</i>", 200),
		`{{define "banner"}}<u>two {{.Data}}</u>{{end}}` + strings.Repeat("<i>2</i>", 300),
	}
	swap := func(n int) {
		tmp := filepath.Join(dir, "banner.tmp")
		// Runs on another goroutine, so no require. The rename makes the
		// change atomic: a reader never sees a partly written file.
		assert.NoError(t, os.WriteFile(tmp, []byte(versions[n%2]), 0o644))
		assert.NoError(t, os.Rename(tmp, filepath.Join(dir, "banner.tmpl")))
	}
	swap(0)

	var bad atomic.Int64
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 8 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				body, err1 := p.Render(t.Context(), "banner.tmpl", nil)
				banner, err2 := p.Render(t.Context(), "banner", "<x>")
				okBody := body == strings.Repeat("<i>1</i>", 200) || body == strings.Repeat("<i>2</i>", 300)
				okBanner := banner == "<b>one &lt;x&gt;</b>" || banner == "<u>two &lt;x&gt;</u>"
				if err1 != nil || err2 != nil || !okBody || !okBanner {
					bad.Add(1)
				}
			}
		})
	}
	n := 0
	renderStress(t, p, func() { n++; swap(n) })
	close(stop)
	wg.Wait()
	assert.Zero(t, bad.Load(), "renders that saw an error or a mixed template set")
}

// html/template refuses to parse into a set that has been executed, so Load
// after the first Render used to fail (or, with alwaysParse, to race).
func TestLoadAfterRender(t *testing.T) {
	for _, alwaysParse := range []bool{true, false} {
		t.Run(fmt.Sprintf("alwaysParse=%v", alwaysParse), func(t *testing.T) {
			setSecrets(t)
			first := writeTemplates(t, map[string]string{"a.tmpl": `a {{.Data}}`})
			second := writeTemplates(t, map[string]string{"b.tmpl": `b {{.Data}}`})
			setConfig(t, map[string]any{"templates.dirs": []string{first}, "templates.alwaysParse": alwaysParse})
			p := Plugin()
			captureNotices(p)
			require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))

			out, err := p.Render(t.Context(), "a.tmpl", 1)
			require.NoError(t, err)
			assert.Equal(t, "a 1", out)

			require.NoError(t, p.Load([]string{second}))
			for name, want := range map[string]string{"a.tmpl": "a 2", "b.tmpl": "b 2"} {
				out, err = p.Render(t.Context(), name, 2)
				require.NoError(t, err)
				assert.Equal(t, want, out)
			}
		})
	}
}

// A Load that fails leaves the previous templates, and the previous list of
// directories, in place.
func TestFailedLoadChangesNothing(t *testing.T) {
	for _, alwaysParse := range []bool{true, false} {
		t.Run(fmt.Sprintf("alwaysParse=%v", alwaysParse), func(t *testing.T) {
			setSecrets(t)
			good := writeTemplates(t, map[string]string{"a.tmpl": `a {{.Data}}`})
			// The broken directory also redefines a.tmpl, and its files parse
			// in this order: a half-built set would have the new a.tmpl.
			broken := writeTemplates(t, map[string]string{"a.tmpl": `REPLACED`, "z.tmpl": `{{.Data`})
			setConfig(t, map[string]any{"templates.dirs": []string{good}, "templates.alwaysParse": alwaysParse})
			p := Plugin()
			captureNotices(p)
			require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))

			require.Error(t, p.Load([]string{broken}))
			for range 2 {
				out, err := p.Render(t.Context(), "a.tmpl", 1)
				require.NoError(t, err)
				assert.Equal(t, "a 1", out)
			}

			// A template that reads a config key that is not exposed is
			// rejected after parsing; that must not install anything either.
			unexposed := writeTemplates(t, map[string]string{"a.tmpl": `REPLACED`, "c.tmpl": `{{index .Config "app.version"}}`})
			require.Error(t, p.Load([]string{unexposed}))
			out, err := p.Render(t.Context(), "a.tmpl", 1)
			require.NoError(t, err)
			assert.Equal(t, "a 1", out)
			_, err = p.Render(t.Context(), "c.tmpl", nil)
			require.Error(t, err)
		})
	}
}

// With alwaysParse a parse error reaches the caller of Render, nothing is
// rendered from the broken files, and fixing the file fixes the next render.
func TestAlwaysParse_ParseErrorSurfacesAndRecovers(t *testing.T) {
	setSecrets(t)
	dir := writeTemplates(t, map[string]string{"a.tmpl": `a {{.Data}}`, "b.tmpl": `b {{.Data}}`})
	setConfig(t, map[string]any{"templates.dirs": []string{dir}, "templates.alwaysParse": true})
	p := Plugin()
	captureNotices(p)
	require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))

	require.NoError(t, os.WriteFile(filepath.Join(dir, "b.tmpl"), []byte(`b {{.Data`), 0o644))
	for _, name := range []string{"a.tmpl", "b.tmpl"} {
		out, err := p.Render(t.Context(), name, 1)
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "b.tmpl")
		assert.Empty(t, out)
	}

	require.NoError(t, os.WriteFile(filepath.Join(dir, "b.tmpl"), []byte(`B {{.Data}}`), 0o644))
	out, err := p.Render(t.Context(), "b.tmpl", 2)
	require.NoError(t, err)
	assert.Equal(t, "B 2", out)
	out, err = p.Render(t.Context(), "a.tmpl", 2)
	require.NoError(t, err)
	assert.Equal(t, "a 2", out)
}

// Without alwaysParse a file that breaks after startup does not matter: the
// set parsed at startup keeps serving.
func TestParsedSetIsStable(t *testing.T) {
	setSecrets(t)
	dir := writeTemplates(t, map[string]string{"a.tmpl": `a {{.Data}}`})
	setConfig(t, map[string]any{"templates.dirs": []string{dir}, "templates.alwaysParse": false})
	p := Plugin()
	require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.tmpl"), []byte(`{{.Data`), 0o644))
	out, err := p.Render(t.Context(), "a.tmpl", 1)
	require.NoError(t, err)
	assert.Equal(t, "a 1", out)
}

func TestAlwaysParse_StartupWarning(t *testing.T) {
	setSecrets(t)
	dir := writeTemplates(t, map[string]string{"a.tmpl": `a`})
	// capture counts the warnings a plugin logs about alwaysParse.
	capture := func(p *TemplatePlugin) *int {
		n := new(int)
		p.logf = func(format string, args ...any) {
			if msg := fmt.Sprintf(format, args...); strings.Contains(msg, "templates.alwaysParse") {
				assert.NotContains(t, msg, "\n")
				assert.Contains(t, msg, "development")
				assert.Contains(t, msg, "production")
				*n++
			}
		}
		return n
	}

	t.Run("Enabled", func(t *testing.T) {
		setConfig(t, map[string]any{"templates.dirs": []string{dir}, "templates.alwaysParse": true})
		p := Plugin()
		n := capture(p)
		require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))
		require.NoError(t, p.Load([]string{dir}))
		for range 3 {
			_, err := p.Render(t.Context(), "a.tmpl", nil)
			require.NoError(t, err)
		}
		assert.Equal(t, 1, *n, "one warning per plugin, not one per render")
	})

	t.Run("EnabledWithoutInit", func(t *testing.T) {
		setConfig(t, map[string]any{"templates.dirs": []string{}, "templates.alwaysParse": true})
		p := Plugin()
		n := capture(p)
		require.NoError(t, p.Load([]string{dir}))
		assert.Equal(t, 1, *n)
	})

	t.Run("Disabled", func(t *testing.T) {
		setConfig(t, map[string]any{"templates.dirs": []string{dir}, "templates.alwaysParse": false})
		p := Plugin()
		n := capture(p)
		require.NoError(t, p.Init(t.Context(), &prefab.Registry{}))
		_, err := p.Render(t.Context(), "a.tmpl", nil)
		require.NoError(t, err)
		assert.Zero(t, *n)
	})
}
