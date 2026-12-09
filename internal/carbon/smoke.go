package carbon

// Gate C: the differential smoke test.
//
// Each build is started in turn, driven through the same routes in headless
// Chromium, and stopped before the other starts, because a project that names
// only a default port cannot hold it twice. The hardened side fails when it
// shows an error the baseline did not, renders a screen blank, or changes its
// visible text beyond a token similarity threshold. Errors are the point: a page
// that throws while still drawing the same text is broken, and a page that drew
// text before and draws none now is broken too.
//
// A Go server is started from the built binary when the profile has one, so the
// API the web app calls is real. Otherwise the built web output is served from
// a small static server with the SPA fallback a bundler's preview would use.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

const (
	// smokeSettle is how long a route is left to run after load, which is what
	// lets a framework fetch and render before the text is read.
	smokeSettle = 900 * time.Millisecond
	// smokeStartTimeout bounds how long a server may take to answer.
	smokeStartTimeout = 25 * time.Second
	// smokeVisitTimeout bounds one side's whole walk through the routes.
	smokeVisitTimeout = 3 * time.Minute
	// smokeMaxRoutes caps the walk: the home page plus the eight routes a
	// person would compare by hand.
	smokeMaxRoutes = 9
	// smokeMaxLinks caps the same-origin links taken from the base page.
	smokeMaxLinks = 8
	// smokeTextSimilarity is the token Jaccard below which a screen changed.
	smokeTextSimilarity = 0.85
	// smokeMaxErrors caps the actionable lines a gate carries.
	smokeMaxErrors = 10
)

// errSmokeNoOutput is a side that has nothing built to serve.
var errSmokeNoOutput = errors.New("nothing was built to serve")

// smokePage is one side's capture of one route.
type smokePage struct {
	console    []string
	exceptions []string
	failed     []string
	text       string
}

// smokeErrors is everything that counts as an error on the screen, normalized
// so a hashed chunk name or a port number does not make an error look new.
func (p *smokePage) smokeErrors(host string) []string {
	all := make([]string, 0, len(p.console)+len(p.exceptions)+len(p.failed))
	all = append(all, p.console...)
	all = append(all, p.exceptions...)
	all = append(all, p.failed...)
	for i := range all {
		all[i] = smokeNormErr(all[i], host)
	}
	return all
}

// Smoke compares the baseline and hardened builds route by route. baseOut and
// headOut are the build outputs of each side: a built Go server is started from
// its binary, a web build is served from its output folder.
func Smoke(ctx context.Context, base, head *Tree, baseOut, headOut []BuildOutput, p Profile) Gate {
	gate := Gate{Name: GateSmoke}
	start := time.Now()
	skip := func(format string, args ...any) Gate {
		gate.Status = GateSkipped
		gate.Detail = fmt.Sprintf(format, args...)
		gate.Seconds = time.Since(start).Seconds()
		return gate
	}
	fail := func(detail string, errs []string) Gate {
		gate.Status = GateFail
		gate.Detail = detail
		gate.Errors = errs
		gate.Seconds = time.Since(start).Seconds()
		return gate
	}

	bin, err := smokeChromium()
	if err != nil {
		return skip("%s", err.Error())
	}

	vctx, cancel := context.WithTimeout(ctx, smokeVisitTimeout)
	defer cancel()

	// The sides run one after the other: a project that names only a default
	// port cannot hold it twice, so the baseline is captured and stopped
	// before the hardened build starts on the same port.
	baseSrv, baseErr := smokeStart(ctx, base, baseOut, p)
	if baseSrv.stop != nil {
		defer baseSrv.stop()
	}
	switch {
	case baseErr == nil:
	case smokePortTaken(baseErr):
		return skip("%s", baseErr.Error())
	case errors.Is(baseErr, errSmokeNoOutput):
		// Start the hardened side too, so the message names the side that
		// built something.
		headSrv, headErr := smokeStart(ctx, head, headOut, p)
		if headSrv.stop != nil {
			headSrv.stop()
		}
		switch {
		case headErr == nil:
			return skip("the baseline built nothing to serve")
		case smokePortTaken(headErr):
			return skip("%s", headErr.Error())
		case errors.Is(headErr, errSmokeNoOutput):
			return skip("nothing was built to serve")
		default:
			return skip("the app did not start: %v", headErr)
		}
	default:
		return skip("the baseline app did not start: %v", baseErr)
	}

	baseTab, err := smokeOpen(vctx, bin, baseSrv.baseURL)
	if err != nil {
		return skip("the browser did not start: %v", err)
	}
	home, err := baseTab.visit("/")
	if err != nil {
		baseTab.close()
		return skip("the baseline app could not be loaded: %v", err)
	}
	basePages := map[string]*smokePage{"/": home}
	routes := smokeRoutes(baseTab.links, baseOut, headOut)
	for _, route := range routes[1:] {
		pg, visitErr := baseTab.visit(route)
		if visitErr != nil {
			pg = &smokePage{failed: []string{"navigation failed: " + visitErr.Error()}}
		}
		basePages[route] = pg
	}
	baseTab.close()
	baseSrv.stop()
	smokeWaitPortFree(baseSrv.port, 5*time.Second)

	headSrv, headErr := smokeStart(ctx, head, headOut, p)
	if headSrv.stop != nil {
		defer headSrv.stop()
	}
	switch {
	case headErr == nil:
	case smokePortTaken(headErr):
		return skip("%s", headErr.Error())
	case errors.Is(headErr, errSmokeNoOutput):
		return fail("the hardened build has nothing to serve", []string{"the hardened build produced no web output and no server binary"})
	default:
		return fail("the hardened app did not start: "+headErr.Error(), []string{testrunOneLine(headErr.Error(), 300)})
	}

	headTab, err := smokeOpen(vctx, bin, headSrv.baseURL)
	if err != nil {
		return skip("the browser did not start: %v", err)
	}
	defer headTab.close()
	headPages := map[string]*smokePage{}
	for _, route := range routes {
		pg, visitErr := headTab.visit(route)
		if visitErr != nil {
			pg = &smokePage{failed: []string{"navigation failed: " + visitErr.Error()}}
		}
		headPages[route] = pg
	}

	gate.Command = "chromium " + strings.Join(routes, " ")
	detail, errs, ok := smokeCompare(routes, basePages, headPages, baseSrv.host)
	if ok {
		gate.Status = GatePass
		gate.Detail = fmt.Sprintf("%d of %d screens behaved the same", len(routes), len(routes))
		gate.Seconds = time.Since(start).Seconds()
		return gate
	}
	return fail(detail, errs)
}

// smokePortTaken reports whether err says the app's fixed port belongs to
// another process, which is the one start failure a person can act on now.
func smokePortTaken(err error) bool {
	var busy smokePortInUse
	return errors.As(err, &busy)
}

// smokeWaitPortFree waits for a port the baseline just released to be
// bindable again, so the hardened side is not started into a stale listener.
func smokeWaitPortFree(port int, timeout time.Duration) {
	if port <= 0 {
		return
	}
	deadline := time.Now().Add(timeout)
	for {
		ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err == nil {
			_ = ln.Close()
			return
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// smokePortInUse is a fixed port another process owns. Smoke turns it into a
// skip with the sentence a person can act on.
type smokePortInUse struct{ port int }

func (e smokePortInUse) Error() string {
	return fmt.Sprintf("port %d is in use; stop the running app and check again", e.port)
}

// smokeServer is one started side: its base URL and how to stop it.
type smokeServer struct {
	baseURL string
	host    string
	port    int
	stop    func()
}

// smokeStart starts one side: the built Go server when the profile has one,
// else the built web output behind a static file server with SPA fallback.
func smokeStart(ctx context.Context, t *Tree, out []BuildOutput, p Profile) (smokeServer, error) {
	if t == nil {
		return smokeServer{}, errSmokeNoOutput
	}
	if goOut, serve, ok := smokeGoServe(out, p); ok {
		srv, err := smokeStartGo(ctx, t, goOut, serve, out)
		if err == nil {
			return srv, nil
		}
		if !errors.Is(err, errSmokeNoOutput) {
			return smokeServer{}, err
		}
	}
	dir := smokeWebDir(t, out, p)
	if dir == "" {
		return smokeServer{}, errSmokeNoOutput
	}
	return smokeStartStatic(dir)
}

// smokeGoServe picks the Go binary and the serve entry that starts it. A serve
// entry only counts when its folder matches the built package; with a single Go
// build and a single serve entry there is nothing to choose.
func smokeGoServe(out []BuildOutput, p Profile) (BuildOutput, Serve, bool) {
	var goOut []BuildOutput
	for _, o := range out {
		if o.Kind == "go" && o.Binary != "" && o.Ran {
			goOut = append(goOut, o)
		}
	}
	if len(goOut) == 0 || len(p.Serve) == 0 {
		return BuildOutput{}, Serve{}, false
	}
	for _, s := range p.Serve {
		for _, o := range goOut {
			if smokeSameProjectDir(s.Dir, o.Dir) {
				return o, s, true
			}
		}
	}
	if len(goOut) == 1 && len(p.Serve) == 1 {
		return goOut[0], p.Serve[0], true
	}
	return BuildOutput{}, Serve{}, false
}

// smokeSameProjectDir compares two root-relative project folders, ignoring a
// leading "./" and a trailing slash.
func smokeSameProjectDir(a, b string) bool {
	norm := func(s string) string {
		s = strings.TrimSpace(s)
		s = strings.TrimPrefix(s, "./")
		return strings.TrimSuffix(s, "/")
	}
	return norm(a) == norm(b)
}

// smokeWebDir finds the web output to serve for one side.
func smokeWebDir(t *Tree, out []BuildOutput, p Profile) string {
	for _, o := range out {
		if o.Kind == "web" && o.OutDir != "" && o.Ran {
			if st, err := os.Stat(o.OutDir); err == nil && st.IsDir() {
				return o.OutDir
			}
		}
	}
	for _, s := range p.Serve {
		if s.WebDir == "" {
			continue
		}
		dir := filepath.Join(t.Dir, filepath.FromSlash(s.WebDir))
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return dir
		}
	}
	return ""
}

// smokeStartStatic serves dir over loopback with the SPA fallback: a path with
// no file of its own gets index.html, which is how a built single-page app is
// served in production.
func smokeStartStatic(dir string) (smokeServer, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return smokeServer{}, fmt.Errorf("carbon: smoke: listen: %w", err)
	}
	srv := &http.Server{Handler: smokeSPA(dir), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	host := ln.Addr().String()
	return smokeServer{
		baseURL: "http://" + host,
		host:    host,
		port:    ln.Addr().(*net.TCPAddr).Port,
		stop: func() {
			shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutdown)
		},
	}, nil
}

// smokeSPA serves a folder, falling back to index.html for a route the build
// does not have as a file.
func smokeSPA(dir string) http.Handler {
	files := http.FileServer(http.Dir(dir))
	index := filepath.Join(dir, "index.html")
	hasIndex := false
	if st, err := os.Stat(index); err == nil && !st.IsDir() {
		hasIndex = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := path.Clean("/" + r.URL.Path)
		target := filepath.Join(dir, filepath.FromSlash(clean))
		if st, err := os.Stat(target); err == nil && !st.IsDir() {
			files.ServeHTTP(w, r)
			return
		}
		if hasIndex {
			http.ServeFile(w, r, index)
			return
		}
		files.ServeHTTP(w, r)
	})
}

// smokeStartGo runs the built binary on its port and waits until it answers.
// The port is a free one when the project can be told which to use, and the
// project's own default otherwise.
func smokeStartGo(ctx context.Context, t *Tree, out BuildOutput, serve Serve, all []BuildOutput) (smokeServer, error) {
	if _, err := os.Stat(out.Binary); err != nil {
		return smokeServer{}, fmt.Errorf("carbon: smoke: built binary: %w", err)
	}
	port, args, env, err := smokeGoArgs(serve)
	if err != nil {
		return smokeServer{}, err
	}
	if serve.WebDir != "" {
		if web := smokeWebDir(t, all, Profile{Serve: []Serve{serve}}); web != "" &&
			web != filepath.Clean(filepath.Join(t.Dir, filepath.FromSlash(serve.WebDir))) {
			if flag := smokeWebDirFlag(ctx, out.Binary, serve.Run); flag != "" {
				args = append(args, flag, web)
			}
		}
	}

	runCtx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(runCtx, out.Binary, args...)
	cmd.Dir = t.Dir
	cmd.Env = append(os.Environ(), env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	tail := &testrunBuffer{max: 4000}
	cmd.Stdout, cmd.Stderr = tail, tail
	if err := cmd.Start(); err != nil {
		cancel()
		return smokeServer{}, fmt.Errorf("carbon: smoke: start %s: %w", filepath.Base(out.Binary), err)
	}
	stopped := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(stopped)
	}()
	stop := func() {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		cancel()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
		}
	}
	baseURL := "http://127.0.0.1:" + strconv.Itoa(port)
	if err := smokeWaitReady(ctx, baseURL, stopped); err != nil {
		stop()
		msg := strings.TrimSpace(tail.String())
		if msg != "" {
			return smokeServer{}, fmt.Errorf("the server did not answer on %s: %v: %s", baseURL, err, testrunOneLine(msg, 400))
		}
		return smokeServer{}, fmt.Errorf("the server did not answer on %s: %v", baseURL, err)
	}
	return smokeServer{baseURL: baseURL, host: "127.0.0.1:" + strconv.Itoa(port), port: port, stop: stop}, nil
}

// smokeGoArgs builds the port arguments for a Go server. A server that takes no
// port at all cannot be moved off its default, which would make the two sides
// collide, so that is reported instead of guessed.
func smokeGoArgs(serve Serve) (int, []string, []string, error) {
	port, err := smokeFreePort()
	if err != nil {
		return 0, nil, nil, err
	}
	var args, env []string
	switch {
	case serve.AddrFlag != "":
		args = append(args, serve.AddrFlag, "127.0.0.1:"+strconv.Itoa(port))
	case serve.PortFlag != "":
		args = append(args, serve.PortFlag, strconv.Itoa(port))
	case serve.PortEnv != "":
		env = append(env, serve.PortEnv+"="+strconv.Itoa(port))
	case serve.Port > 0:
		port = serve.Port
		if err := smokePortFree(port); err != nil {
			return 0, nil, nil, smokePortInUse{port: port}
		}
	default:
		return 0, nil, nil, errors.New("the server takes no port setting, so it cannot be started on a known port")
	}
	return port, args, env, nil
}

// smokeWebDirFlag names the flag that points a Go server at its web folder. The
// serve command is read first; when it carries no such flag, the binary's own
// usage is asked, because a wrong guess would stop the server.
func smokeWebDirFlag(ctx context.Context, binary, run string) string {
	if flag := smokeFlagIn(run); flag != "" {
		return flag
	}
	hctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(hctx, binary, "-h")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, _ := cmd.CombinedOutput()
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	return smokeFlagIn(string(out))
}

// smokeFlagIn finds a flag whose name reads like the web folder.
func smokeFlagIn(text string) string {
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.HasPrefix(fields[0], "-") {
			continue
		}
		name := strings.TrimLeft(fields[0], "-")
		if i := strings.IndexByte(name, '='); i >= 0 {
			name = name[:i]
		}
		switch strings.ToLower(name) {
		case "web", "webdir", "web-dir", "webroot", "static", "static-dir", "public", "assets", "dist", "frontend", "dir":
			return "-" + name
		}
	}
	return ""
}

// smokeFreePort asks the kernel for a port and gives it back. A server that
// starts a moment later may lose the race to another process, which is why the
// readiness check fails loudly instead of navigating during a failed start.
func smokeFreePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("carbon: smoke: free port: %w", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// smokePortFree reports whether a fixed port is available.
func smokePortFree(port int) error {
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return fmt.Errorf("carbon: smoke: port %d is in use", port)
	}
	return ln.Close()
}

// smokeWaitReady polls base until the server answers or exits.
func smokeWaitReady(ctx context.Context, base string, stopped <-chan struct{}) error {
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(smokeStartTimeout)
	for {
		select {
		case <-stopped:
			return errors.New("the process exited before it answered")
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		resp, err := client.Get(base + "/")
		if err == nil {
			_ = resp.Body.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("no answer in %s", smokeStartTimeout)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// smokeTab is one browser tab plus the listeners that record what each route
// did. Events land on the tab's goroutine, so the state is guarded.
type smokeTab struct {
	tctx   context.Context
	cancel func()
	host   string
	mu     sync.Mutex
	cur    *smokePage
	urls   map[network.RequestID]string
	links  []string
}

// smokeOpen starts a headless Chromium for one side, with the sandbox kept
// unless the machine cannot run it (root, or a container).
func smokeOpen(parent context.Context, bin, baseURL string) (*smokeTab, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	opts := append([]chromedp.ExecAllocatorOption{}, chromedp.DefaultExecAllocatorOptions[:]...)
	opts = append(opts,
		chromedp.ExecPath(bin),
		chromedp.Headless,
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.Flag("no-first-run", true),
		chromedp.WindowSize(1280, 900),
	)
	if os.Geteuid() == 0 || smokeInContainer() {
		opts = append(opts, chromedp.NoSandbox)
	}
	actx, cancelAlloc := chromedp.NewExecAllocator(parent, opts...)
	tctx, cancelTab := chromedp.NewContext(actx)
	tab := &smokeTab{
		tctx: tctx,
		cancel: func() {
			cancelTab()
			cancelAlloc()
		},
		host: u.Host,
		urls: map[network.RequestID]string{},
	}
	err = chromedp.Do(tctx, chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		if _, err := cdp.Call(ctx, t, network.Enable, network.EnableParams{}); err != nil {
			return err
		}
		if _, err := cdp.Call(ctx, t, runtime.Enable, cdp.Empty{}); err != nil {
			return err
		}
		return chromedp.Listen(ctx, tab.event)
	}))
	if err != nil {
		tab.cancel()
		return nil, err
	}
	return tab, nil
}

func (t *smokeTab) close() { t.cancel() }

// smokeInContainer reports whether Chrome's sandbox is unavailable here, which
// is the only case in which dropping it protects nothing.
func smokeInContainer() bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	if os.Getenv("container") != "" {
		return true
	}
	return false
}

// smokeChromium resolves the browser the same way the rest of Sentinel does:
// $SENTINEL_CHROMIUM first, then the usual names and install paths.
func smokeChromium() (string, error) {
	if p := strings.TrimSpace(os.Getenv("SENTINEL_CHROMIUM")); p != "" {
		return p, nil
	}
	for _, cand := range []string{
		"chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome",
		"/Applications/Chromium.app/Contents/MacOS/Chromium",
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome",
		"/snap/bin/chromium",
	} {
		if p, err := exec.LookPath(cand); err == nil {
			return p, nil
		}
		if st, err := os.Stat(cand); err == nil && !st.IsDir() && st.Mode().Perm()&0o111 != 0 {
			return cand, nil
		}
	}
	return "", errors.New("no chromium found (install chromium or set SENTINEL_CHROMIUM)")
}

// event records one browser event for the route being visited.
func (t *smokeTab) event(ev any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch e := ev.(type) {
	case *network.EventRequestWillBeSent:
		if e.Request != nil && len(t.urls) < 2000 {
			t.urls[e.RequestID] = e.Request.URL
		}
	case *runtime.EventConsoleAPICalled:
		if e.Type != runtime.ConsoleAPICalledTypeError || t.cur == nil {
			return
		}
		t.cur.console = append(t.cur.console, smokeArgsText(e.Args))
	case *runtime.EventExceptionThrown:
		if t.cur == nil || e.ExceptionDetails == nil {
			return
		}
		t.cur.exceptions = append(t.cur.exceptions, smokeExceptionText(e.ExceptionDetails))
	case *network.EventResponseReceived:
		if t.cur == nil || e.Response == nil || e.Response.Status < 500 {
			return
		}
		if !smokeSameHost(t.host, e.Response.URL) {
			return
		}
		t.cur.failed = append(t.cur.failed, fmt.Sprintf("HTTP %d on %s", e.Response.Status, smokePath(e.Response.URL)))
	case *network.EventLoadingFailed:
		if t.cur == nil || e.Canceled || strings.Contains(e.ErrorText, "ERR_ABORTED") {
			return
		}
		raw := t.urls[e.RequestID]
		if !smokeSameHost(t.host, raw) {
			return
		}
		t.cur.failed = append(t.cur.failed, "request failed: "+e.ErrorText+" "+smokePath(raw))
	}
}

// visit navigates one route and records its page. Events are attached only
// while the route is being loaded and settled, so the next route starts clean.
// No lock is held while the browser runs: the listener needs it to record.
func (t *smokeTab) visit(route string) (*smokePage, error) {
	pg := &smokePage{}
	t.mu.Lock()
	t.cur = pg
	t.mu.Unlock()
	navigateErr := chromedp.Do(t.tctx, chromedp.Navigate(t.baseURL()+route))
	_ = chromedp.Do(t.tctx, chromedp.Sleep(smokeSettle))
	text, textErr := chromedp.Run(t.tctx, chromedp.Evaluate[string](`document.body ? document.body.innerText : ""`))
	var links []string
	if route == "/" {
		if hrefs, err := chromedp.Run(t.tctx, chromedp.Evaluate[[]string](
			`Array.from(document.querySelectorAll('a[href]')).map(a => a.getAttribute('href')).filter(Boolean)`)); err == nil {
			links = hrefs
		}
	}
	t.mu.Lock()
	if textErr == nil {
		pg.text = smokeNormText(text)
	}
	if route == "/" {
		t.links = links
	}
	if t.cur == pg {
		t.cur = nil
	}
	t.mu.Unlock()
	if navigateErr != nil {
		return pg, navigateErr
	}
	return pg, nil
}

// baseURL is the origin the tab was opened on.
func (t *smokeTab) baseURL() string {
	return "http://" + t.host
}

// smokeRoute turns an href into a path on the app, or "" when it leaves it.
func smokeRoute(href string) string {
	href = strings.TrimSpace(href)
	if href == "" || strings.HasPrefix(href, "#") || strings.HasPrefix(href, "mailto:") ||
		strings.HasPrefix(href, "tel:") || strings.HasPrefix(href, "javascript:") {
		return ""
	}
	u, err := url.Parse(href)
	if err != nil {
		return ""
	}
	if u.IsAbs() || strings.HasPrefix(href, "//") {
		return ""
	}
	p := u.Path
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if smokeAssetPath(p) {
		return ""
	}
	return p
}

// smokeAssetPath reports a link to a file rather than a screen.
func smokeAssetPath(p string) bool {
	base := path.Base(p)
	for _, ext := range []string{".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
		".ico", ".webp", ".avif", ".woff", ".woff2", ".ttf", ".pdf", ".zip", ".json", ".txt", ".xml"} {
		if strings.HasSuffix(strings.ToLower(base), ext) {
			return true
		}
	}
	return false
}

// smokeRoutes builds the ordered route list: the home page, the links the base
// page rendered, then the client routes found in the built JavaScript.
func smokeRoutes(links []string, outs ...[]BuildOutput) []string {
	routes := []string{"/"}
	seen := map[string]bool{"/": true}
	add := func(route string) {
		if route == "" || seen[route] {
			return
		}
		seen[route] = true
		routes = append(routes, route)
	}
	taken := 0
	for _, link := range links {
		if taken >= smokeMaxLinks {
			break
		}
		if route := smokeRoute(link); route != "" && route != "/" {
			add(route)
			taken++
		}
	}
	var extra []string
	for _, out := range outs {
		extra = append(extra, smokeJSRoutes(out)...)
	}
	sort.Strings(extra)
	for _, route := range extra {
		if len(routes) >= smokeMaxRoutes {
			break
		}
		add(route)
	}
	if len(routes) > smokeMaxRoutes {
		routes = routes[:smokeMaxRoutes]
	}
	return routes
}

// smokeRouteLiteral matches the paths a router config names: the screens a
// click would reach. Param routes are skipped because they cannot be visited
// without an id.
var (
	smokeRouteLiteral = regexp.MustCompile(`(?:path|to|href|navigate)\s*[:=]\s*["'\x60](/[A-Za-z0-9_\-./]*)["'\x60]`)
	smokeRouteParam   = regexp.MustCompile(`[:*{}\[\]]`)
)

// smokeJSRoutes scans up to 40 script files, 4 MB in total, for route literals.
func smokeJSRoutes(outs []BuildOutput) []string {
	var routes []string
	seen := map[string]bool{}
	var read int64
	var files int
	for _, out := range outs {
		if out.Kind != "web" || out.OutDir == "" || !out.Ran {
			continue
		}
		_ = filepath.WalkDir(out.OutDir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || files >= 40 || read > 4<<20 {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(p))
			if ext != ".js" && ext != ".mjs" {
				return nil
			}
			body, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			files++
			read += int64(len(body))
			for _, m := range smokeRouteLiteral.FindAllSubmatch(body, -1) {
				route := string(m[1])
				if smokeRouteParam.MatchString(route) || smokeAssetPath(route) {
					continue
				}
				if !seen[route] {
					seen[route] = true
					routes = append(routes, route)
				}
			}
			return nil
		})
	}
	return routes
}

// smokeCompare diffs the two sides route by route and returns a plain detail,
// the actionable lines, and whether everything matched.
func smokeCompare(routes []string, base, head map[string]*smokePage, host string) (string, []string, bool) {
	var errs []string
	var newErrRoutes, blankRoutes, textRoutes []string
	newErrCount := 0
	for _, route := range routes {
		b, h := base[route], head[route]
		if b == nil || h == nil {
			errs = append(errs, route+": one side was not captured")
			newErrRoutes = append(newErrRoutes, route)
			continue
		}
		baseErrs := smokeErrorSet(b, host)
		for _, line := range h.smokeErrors(host) {
			if baseErrs[line] > 0 {
				baseErrs[line]--
				continue
			}
			newErrCount++
			if len(errs) < smokeMaxErrors {
				errs = append(errs, route+": "+line)
			}
			if len(newErrRoutes) == 0 || newErrRoutes[len(newErrRoutes)-1] != route {
				newErrRoutes = append(newErrRoutes, route)
			}
		}
		if strings.TrimSpace(h.text) == "" && strings.TrimSpace(b.text) != "" {
			blankRoutes = append(blankRoutes, route)
			if len(errs) < smokeMaxErrors {
				errs = append(errs, route+": the screen is blank but the baseline showed text")
			}
			continue
		}
		if strings.TrimSpace(h.text) != "" || strings.TrimSpace(b.text) != "" {
			if sim := smokeJaccard(b.text, h.text); sim < smokeTextSimilarity {
				textRoutes = append(textRoutes, route)
				if len(errs) < smokeMaxErrors {
					errs = append(errs, fmt.Sprintf("%s: the text changed (%.0f%% similar)", route, sim*100))
				}
			}
		}
	}
	if len(errs) == 0 {
		return "", nil, true
	}
	var parts []string
	if newErrCount > 0 {
		parts = append(parts, fmt.Sprintf("%d new error%s on %s", newErrCount, smokePlural(newErrCount), smokeList(newErrRoutes)))
	}
	if len(blankRoutes) > 0 {
		parts = append(parts, "blank screen on "+smokeList(blankRoutes))
	}
	if len(textRoutes) > 0 {
		parts = append(parts, "the text changed on "+smokeList(textRoutes))
	}
	if len(parts) == 0 {
		parts = append(parts, "the screens differ")
	}
	if len(errs) > smokeMaxErrors {
		errs = errs[:smokeMaxErrors]
	}
	return strings.Join(parts, "; "), errs, false
}

func smokePlural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// smokeList joins route names for a sentence, capped so the detail stays short.
func smokeList(routes []string) string {
	uniq := make([]string, 0, len(routes))
	seen := map[string]bool{}
	for _, r := range routes {
		if !seen[r] {
			seen[r] = true
			uniq = append(uniq, r)
		}
	}
	if len(uniq) > 4 {
		return strings.Join(uniq[:4], ", ") + " and more"
	}
	return strings.Join(uniq, ", ")
}

// smokeErrorSet is the multiset of the baseline's normalized errors.
func smokeErrorSet(p *smokePage, host string) map[string]int {
	set := map[string]int{}
	for _, line := range p.smokeErrors(host) {
		set[line]++
	}
	return set
}

// smokeArgsText renders console call arguments as one line.
func smokeArgsText(args []*runtime.RemoteObject) string {
	parts := make([]string, 0, len(args))
	for _, a := range args {
		parts = append(parts, smokeArgText(a))
	}
	return strings.Join(parts, " ")
}

// smokeArgText is one console argument: its description, or a string value,
// or its type when the browser sent neither.
func smokeArgText(a *runtime.RemoteObject) string {
	if a == nil {
		return ""
	}
	if a.Description != "" {
		return a.Description
	}
	if a.Type == runtime.RemoteObjectTypeString && len(a.Value) > 0 {
		var s string
		if err := json.Unmarshal(a.Value, &s); err == nil {
			return s
		}
	}
	return a.Type.String()
}

// smokeExceptionText renders an uncaught exception.
func smokeExceptionText(d *runtime.ExceptionDetails) string {
	text := d.Text
	if d.Exception != nil && d.Exception.Description != "" {
		if text != "" {
			text += ": "
		}
		text += d.Exception.Description
	}
	return text
}

// smokeSameHost reports whether raw points at the app's own origin.
func smokeSameHost(host, raw string) bool {
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "data", "blob", "about":
		return false
	}
	return strings.EqualFold(u.Host, host)
}

// smokePath is the path of a URL, for error lines.
func smokePath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return raw
	}
	return u.Path
}

// smokeNormErr makes an error line comparable across builds: whitespace
// collapsed, the loopback origin replaced, and hashed asset names blanked.
var (
	smokeHexToken = regexp.MustCompile(`\b[0-9a-f]{8,}\b`)
	smokeOriginRe = regexp.MustCompile(`https?://(?:127\.0\.0\.1|localhost)(?::\d+)?`)
)

func smokeNormErr(line, host string) string {
	line = strings.Join(strings.Fields(line), " ")
	line = smokeOriginRe.ReplaceAllString(line, "http://app")
	line = smokeHexToken.ReplaceAllString(line, "hash")
	if host != "" {
		line = strings.ReplaceAll(line, host, "app")
	}
	return strings.TrimSpace(line)
}

// smokeNormText collapses whitespace so layout does not count as a change.
func smokeNormText(text string) string {
	return strings.Join(strings.Fields(text), " ")
}

// smokeJaccard is the token Jaccard similarity of two normalized texts.
func smokeJaccard(a, b string) float64 {
	as, bs := smokeTokens(a), smokeTokens(b)
	if len(as) == 0 && len(bs) == 0 {
		return 1
	}
	inter := 0
	for tok := range as {
		if bs[tok] {
			inter++
		}
	}
	union := len(as) + len(bs) - inter
	if union == 0 {
		return 1
	}
	return float64(inter) / float64(union)
}

// smokeTokens is the set of words a text is made of.
func smokeTokens(text string) map[string]bool {
	set := map[string]bool{}
	for _, tok := range strings.Fields(strings.ToLower(text)) {
		set[tok] = true
	}
	return set
}
