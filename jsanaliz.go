// jsanaliz - minimal JS recon toolkit. Standard library only, single binary.
//
//	jsanaliz discover <target> [route...]   find JS URLs  -> all_js_urls_<host>.txt
//	jsanaliz clean    <file>                strip CDN/analytics noise, dedupe
//	jsanaliz fetch    <urls.txt>            download the JS files
//	jsanaliz analyze  <dir>                 endpoints / secrets / source maps / buckets
//	                        [-u urls.txt]    optionally run LinkFinder against discovered JS URLs
//	jsanaliz all      <target> [route...]   discover -> clean -> fetch -> analyze
package main

import (
	"bufio"
	"crypto/sha1"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	version   = "0.2.0"
	defaultUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	maxBody   = 50 << 20 // 50 MB cap per response
)

// ---------- logging ----------

func info(f string, a ...any) { fmt.Fprintf(os.Stderr, "[+] "+f+"\n", a...) }
func warn(f string, a ...any) { fmt.Fprintf(os.Stderr, "[!] "+f+"\n", a...) }

// ---------- shared flags / HTTP ----------

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

type common struct {
	verbose  bool
	ua       string
	timeout  time.Duration
	insecure bool
	headers  multi
}

func (c *common) regVerbose(s *flag.FlagSet) {
	s.BoolVar(&c.verbose, "v", false, "verbose output (stderr)")
}

func (c *common) regNet(s *flag.FlagSet) {
	c.regVerbose(s)
	s.StringVar(&c.ua, "A", defaultUA, "User-Agent")
	s.DurationVar(&c.timeout, "timeout", 15*time.Second, "request timeout")
	s.BoolVar(&c.insecure, "k", false, "skip TLS verification")
	s.Var(&c.headers, "H", "extra header 'Key: Value' (repeatable, e.g. cookies)")
}

func (c *common) logf(f string, a ...any) {
	if c.verbose {
		fmt.Fprintf(os.Stderr, "[*] "+f+"\n", a...)
	}
}

func (c *common) client() *http.Client {
	return &http.Client{
		Timeout: c.timeout,
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: c.insecure},
			MaxIdleConnsPerHost: 16,
		},
	}
}

// get fetches a URL. gzip/deflate is decoded automatically by net/http.
func (c *common) get(cl *http.Client, u string) ([]byte, int, error) {
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", c.ua)
	for _, h := range c.headers {
		if k, v, ok := strings.Cut(h, ":"); ok {
			req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return b, resp.StatusCode, err
}

// parse lets flags and positional args be mixed in any order.
func parse(set *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := set.Parse(args); err != nil {
			return nil, err
		}
		if set.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, set.Arg(0))
		args = set.Args()[1:]
	}
}

func newSet(name, usage string) *flag.FlagSet {
	set := flag.NewFlagSet(name, flag.ContinueOnError)
	set.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: jsanaliz %s\n\nFlags:\n", usage)
		set.PrintDefaults()
	}
	return set
}

// ---------- discover ----------

var (
	reBuildID = regexp.MustCompile(`"buildId":"([^"]+)"`)
	reAttr    = regexp.MustCompile(`(?:src|href)=["']([^"']*\.js\b[^"']*)["']`)
	reNext    = regexp.MustCompile(`/_next/static/[^"'\\\s<>()]+?\.js\b`)
	reChunk   = regexp.MustCompile(`"(static/[^"]+\.js)"`)
	reJSURL   = regexp.MustCompile(`\.js(\?|$)`)
)

func normalizeTarget(t string) (*url.URL, error) {
	if !strings.Contains(t, "://") {
		t = "https://" + t
	}
	u, err := url.Parse(t)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid target %q", t)
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u, nil
}

func discover(c *common, target string, routes []string, out string) (string, error) {
	base, err := normalizeTarget(target)
	if err != nil {
		return "", err
	}
	origin := base.Scheme + "://" + base.Host
	if out == "" {
		out = "all_js_urls_" + base.Hostname() + ".txt"
	}
	cl := c.client()
	found := map[string]bool{}

	add := func(src, raw string) {
		raw = html.UnescapeString(strings.TrimSpace(raw))
		ref, err := url.Parse(raw)
		if err != nil {
			return
		}
		u := base.ResolveReference(ref)
		if u.Scheme != "http" && u.Scheme != "https" {
			return
		}
		u.Fragment = ""
		s := u.String()
		if !found[s] {
			found[s] = true
			c.logf("%-8s %s", src, s)
		}
	}

	// 1. HTML of every known route: <script src>, <link href>, inline Next.js refs
	var home string
	for i, r := range append([]string{"/"}, routes...) {
		ref, err := url.Parse(r)
		if err != nil {
			warn("bad route %q", r)
			continue
		}
		pu := base.ResolveReference(ref).String()
		body, code, err := c.get(cl, pu)
		if err != nil {
			warn("%s: %v", pu, err)
			continue
		}
		c.logf("GET %s -> %d (%d bytes)", pu, code, len(body))
		s := string(body)
		if i == 0 {
			home = s
		}
		for _, m := range reAttr.FindAllStringSubmatch(s, -1) {
			add("html", m[1])
		}
		for _, m := range reNext.FindAllString(s, -1) {
			add("next", m)
		}
	}

	// 2. Next.js build manifests (pages router + app router)
	if m := reBuildID.FindStringSubmatch(home); m != nil {
		id := m[1]
		c.logf("buildId: %s", id)
		if b, code, err := c.get(cl, origin+"/_next/static/"+id+"/_buildManifest.js"); err == nil && code == 200 {
			for _, m := range reChunk.FindAllStringSubmatch(string(b), -1) {
				add("manifest", "/_next/"+m[1])
			}
		}
		if b, code, err := c.get(cl, origin+"/_next/static/"+id+"/app-build-manifest.json"); err == nil && code == 200 {
			var d struct {
				Pages map[string][]string `json:"pages"`
			}
			if json.Unmarshal(b, &d) == nil {
				for _, files := range d.Pages {
					for _, f := range files {
						if strings.HasSuffix(f, ".js") {
							add("appman", "/_next/"+f)
						}
					}
				}
			}
		}
	} else {
		c.logf("buildId not found (not Next.js, or not on homepage)")
	}

	// 3. Optional crawl if katana is installed
	if p, err := exec.LookPath("katana"); err == nil {
		c.logf("katana crawl (depth 2)")
		o, _ := exec.Command(p, "-u", origin, "-d", "2", "-silent", "-jc", "-H", "User-Agent: "+c.ua).Output()
		for _, l := range strings.Split(string(o), "\n") {
			if l = strings.TrimSpace(l); reJSURL.MatchString(l) {
				add("katana", l)
			}
		}
	} else {
		c.logf("katana not found (optional, improves coverage)")
	}

	urls := make([]string, 0, len(found))
	for u := range found {
		urls = append(urls, u)
	}
	sort.Strings(urls)
	data := strings.Join(urls, "\n")
	if len(urls) > 0 {
		data += "\n"
	}
	if out == "-" {
		fmt.Print(data)
	} else if err := os.WriteFile(out, []byte(data), 0o644); err != nil {
		return "", err
	}
	info("%d unique JS URL(s) -> %s", len(urls), out)
	return out, nil
}

// loadTargets reads one target per line ('-' = stdin). Blank lines and # comments are skipped.
func loadTargets(path string) ([]string, error) {
	var r io.Reader = os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") || seen[l] {
			continue
		}
		seen[l] = true
		out = append(out, l)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no targets in %s", path)
	}
	return out, sc.Err()
}

// targetsAndRoutes resolves -t / positional args into targets plus shared routes.
func targetsAndRoutes(tf string, pos []string, routes multi) ([]string, []string, error) {
	if tf != "" {
		t, err := loadTargets(tf)
		return t, append(routes, pos...), err
	}
	if len(pos) < 1 {
		return nil, nil, errors.New("missing <target> (or -t targets.txt)")
	}
	return pos[:1], append(routes, pos[1:]...), nil
}

func cmdDiscover(args []string) error {
	set := newSet("discover", "discover [flags] (<target> | -t targets.txt) [route...]")
	var c common
	c.regNet(set)
	var routes multi
	out := set.String("o", "", "output file, '-' for stdout (single target only, default all_js_urls_<host>.txt)")
	tf := set.String("t", "", "file with targets, one per line ('-' = stdin)")
	set.Var(&routes, "r", "extra route to scan on every target (repeatable)")
	pos, err := parse(set, args)
	if err != nil {
		return err
	}
	targets, rts, err := targetsAndRoutes(*tf, pos, routes)
	if err != nil {
		set.Usage()
		return err
	}
	if len(targets) > 1 && *out != "" && *out != "-" {
		return errors.New("-o with multiple targets would overwrite; omit -o (one file per host)")
	}
	failed := 0
	for _, t := range targets {
		c.logf("target %s", t)
		if _, err := discover(&c, t, rts, *out); err != nil {
			warn("%s: %v", t, err)
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d target(s) failed", failed, len(targets))
	}
	return nil
}

// ---------- clean ----------

var defaultNoise = []string{
	`chrome-extension://`, `moz-extension://`,
	`googletagmanager\.com`, `google-analytics\.com`, `googlesyndication\.com`,
	`doubleclick\.net`, `facebook\.net`, `hotjar\.com`, `clarity\.ms`,
	`cdn-cgi/`, `cdn\.jsdelivr\.net`, `cdnjs\.cloudflare\.com`, `unpkg\.com`,
}

func clean(c *common, file string, backup bool, extra []string) error {
	re, err := regexp.Compile(strings.Join(append(append([]string{}, defaultNoise...), extra...), "|"))
	if err != nil {
		return fmt.Errorf("bad -x pattern: %w", err)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	var kept []string
	removed := 0
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "":
		case re.MatchString(l):
			removed++
			c.logf("noise %s", l)
		case seen[l]:
			removed++
			c.logf("dup   %s", l)
		default:
			seen[l] = true
			kept = append(kept, l)
		}
	}
	if backup {
		if err := os.WriteFile(file+".bak", data, 0o644); err != nil {
			return err
		}
		c.logf("backup -> %s.bak", file)
	}
	out := strings.Join(kept, "\n")
	if len(kept) > 0 {
		out += "\n"
	}
	if err := os.WriteFile(file, []byte(out), 0o644); err != nil {
		return err
	}
	info("cleaned %s: removed %d, %d remaining", file, removed, len(kept))
	return nil
}

func cmdClean(args []string) error {
	set := newSet("clean", "clean [flags] <file>")
	var c common
	c.regVerbose(set)
	noBak := set.Bool("n", false, "do not keep a .bak backup")
	var extra multi
	set.Var(&extra, "x", "extra regex to exclude (repeatable)")
	pos, err := parse(set, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		set.Usage()
		return errors.New("need exactly one <file>")
	}
	return clean(&c, pos[0], !*noBak, extra)
}

// ---------- fetch ----------

var reUnsafe = regexp.MustCompile(`[^A-Za-z0-9._-]`)

func fileName(u string) string {
	n := strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	n = reUnsafe.ReplaceAllString(n, "_")
	if len(n) > 150 {
		h := sha1.Sum([]byte(u))
		n = n[:140] + "_" + hex.EncodeToString(h[:4])
	}
	return n
}

func defaultOutDir(input string) string {
	b := filepath.Base(input)
	if strings.HasPrefix(b, "all_js_urls_") {
		return "js_downloads_" + strings.TrimSuffix(strings.TrimPrefix(b, "all_js_urls_"), ".txt")
	}
	return "js_downloads"
}

func fetch(c *common, input, outdir string, workers int) (string, error) {
	f, err := os.Open(input)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var urls []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			urls = append(urls, l)
		}
	}
	if outdir == "" {
		outdir = defaultOutDir(input)
	}
	if err := os.MkdirAll(outdir, 0o755); err != nil {
		return "", err
	}
	if workers < 1 {
		workers = 1
	}

	cl := c.client()
	ch := make(chan string)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, fail := 0, 0
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for u := range ch {
				body, code, err := c.get(cl, u)
				good := false
				switch {
				case err != nil:
					warn("%s: %v", u, err)
				case code != 200:
					warn("%s: HTTP %d", u, code)
				default:
					p := filepath.Join(outdir, fileName(u))
					if err := os.WriteFile(p, body, 0o644); err != nil {
						warn("%s: %v", p, err)
					} else {
						good = true
						c.logf("%s -> %s (%d bytes)", u, p, len(body))
					}
				}
				mu.Lock()
				if good {
					ok++
				} else {
					fail++
				}
				mu.Unlock()
			}
		}()
	}
	for _, u := range urls {
		ch <- u
	}
	close(ch)
	wg.Wait()
	info("downloaded %d/%d file(s) -> %s (%d failed)", ok, len(urls), outdir, fail)
	return outdir, nil
}

func cmdFetch(args []string) error {
	set := newSet("fetch", "fetch [flags] <urls.txt>")
	var c common
	c.regNet(set)
	outdir := set.String("o", "", "output dir (default js_downloads_<host>)")
	workers := set.Int("c", 8, "concurrent downloads")
	pos, err := parse(set, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		set.Usage()
		return errors.New("need exactly one <urls.txt>")
	}
	_, err = fetch(&c, pos[0], *outdir, *workers)
	return err
}

// ---------- analyze ----------

var (
	reMap    = regexp.MustCompile(`sourceMappingURL=([^\s*]+)`)
	reBucket = regexp.MustCompile(`(?i)[a-z0-9.-]+\.s3[.-][a-z0-9.-]*amazonaws\.com|[a-z0-9.-]+\.blob\.core\.windows\.net|storage\.googleapis\.com/[a-z0-9.-]+`)
	secrets  = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"aws-access-key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
		{"google-api-key", regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`)},
		{"jwt", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)},
		{"private-key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
		{"slack-token", regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,}`)},
	}
)

func have(bin string) bool { _, err := exec.LookPath(bin); return err == nil }

// run streams an external tool's stdout; files are passed in chunks to stay under ARG_MAX.
func run(c *common, bin string, pre []string, files []string, post ...string) {
	const step = 200
	for i := 0; i < len(files); i += step {
		end := i + step
		if end > len(files) {
			end = len(files)
		}
		args := append(append([]string{}, pre...), files[i:end]...)
		args = append(args, post...)
		c.logf("run %s %s (%d file(s))", bin, strings.Join(pre, " "), end-i)
		cmd := exec.Command(bin, args...)
		cmd.Stdout = os.Stdout
		if c.verbose {
			cmd.Stderr = os.Stderr
		}
		_ = cmd.Run()
	}
}

// resolveLinkFinder returns the configured LinkFinder script path. The upstream
// project is distributed as linkfinder.py rather than a stable Go-style CLI binary.
func resolveLinkFinder(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if env := os.Getenv("LINKFINDER_SCRIPT"); env != "" {
		return env
	}
	if p, err := exec.LookPath("linkfinder.py"); err == nil {
		return p
	}
	return ""
}

// runCommand streams an optional external tool's output and reports failures
// without aborting the remaining analysis stages.
func runCommand(c *common, bin string, args ...string) {
	c.logf("run %s %s", bin, strings.Join(args, " "))
	cmd := exec.Command(bin, args...)
	cmd.Stdout = os.Stdout
	if c.verbose {
		cmd.Stderr = os.Stderr
	}
	if err := cmd.Run(); err != nil {
		warn("%s failed: %v", bin, err)
	}
}

func runLinkFinder(c *common, script, python string, inputs []string) {
	script = resolveLinkFinder(script)
	if script == "" {
		warn("LinkFinder not found (skipped): set LINKFINDER_SCRIPT or use -linkfinder /path/to/LinkFinder/linkfinder.py")
		return
	}
	if python == "" {
		python = os.Getenv("LINKFINDER_PYTHON")
	}
	if python == "" {
		var err error
		python, err = exec.LookPath("python3")
		if err != nil {
			warn("python3 not found; LinkFinder skipped")
			return
		}
	}
	if len(inputs) == 0 {
		warn("LinkFinder skipped: no JS URLs or files to analyze")
		return
	}

	fmt.Printf("\n=== LinkFinder: endpoints (%d input(s)) ===\n", len(inputs))
	for _, input := range inputs {
		fmt.Printf("\n--- %s ---\n", input)
		args := []string{script, "-i", input, "-o", "cli"}
		c.logf("run %s %s", python, strings.Join(args, " "))
		cmd := exec.Command(python, args...)
		cmd.Stdout = os.Stdout
		if c.verbose {
			cmd.Stderr = os.Stderr
		}
		if err := cmd.Run(); err != nil {
			warn("LinkFinder failed for %s: %v", input, err)
		}
	}
}

func analyze(c *common, dir string, noExt bool, urlsFile, linkFinderScript, linkFinderPython string) error {
	var files []string
	if err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // Keep scanning; unreadable entries are skipped.
		}
		if d.Type().IsRegular() {
			files = append(files, p)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("walk %s: %w", dir, err)
	}
	if len(files) == 0 {
		return fmt.Errorf("no files in %s", dir)
	}
	sort.Strings(files)
	section := func(t string) { fmt.Printf("\n=== %s ===\n", t) }

	if !noExt {
		if have("jsluice") {
			section("jsluice: URLs")
			run(c, "jsluice", []string{"urls"}, files)
			section("jsluice: secrets")
			run(c, "jsluice", []string{"secrets"}, files)
		} else {
			warn("jsluice not installed (skipped): go install github.com/BishopFox/jsluice/cmd/jsluice@latest")
		}

		// LinkFinder accepts one URL or local file per invocation; it does
		// not accept a plain text URL-list file as a single input. When
		// -u is supplied, invoke it once for each URL in that list.
		// Otherwise, analyze the already-downloaded files individually.
		var linkInputs []string
		if urlsFile != "" {
			var err error
			linkInputs, err = loadTargets(urlsFile)
			if err != nil {
				warn("LinkFinder URL list %s: %v", urlsFile, err)
			}
		}
		if len(linkInputs) == 0 {
			linkInputs = files
		}
		runLinkFinder(c, linkFinderScript, linkFinderPython, linkInputs)

		if have("jsleak") {
			section("jsleak: secrets and endpoints")
			runCommand(c, "jsleak", dir, "-r", "--format", "text")
		} else {
			warn("jsleak not installed (skipped): install with pipx or pip; see https://github.com/zainnadeem786/jsleak")
		}

		if have("trufflehog") {
			section("trufflehog: secrets")
			run(c, "trufflehog", []string{"filesystem"}, []string{dir}, "--no-update")
		} else {
			warn("trufflehog not installed (skipped): https://github.com/trufflesecurity/trufflehog#installation")
		}
	}

	buckets := map[string]bool{}
	var maps, hits []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		s := string(b)
		for _, m := range reMap.FindAllStringSubmatch(s, -1) {
			maps = append(maps, f+" -> "+m[1])
		}
		for _, m := range reBucket.FindAllString(s, -1) {
			buckets[strings.ToLower(m)] = true
		}
		for _, sec := range secrets {
			for _, m := range sec.re.FindAllString(s, -1) {
				if len(m) > 80 {
					m = m[:80] + "..."
				}
				hits = append(hits, fmt.Sprintf("%s: [%s] %s", f, sec.name, m))
			}
		}
	}
	section("built-in: secret patterns")
	fmt.Println(strings.Join(hits, "\n"))
	section("built-in: source map references")
	fmt.Println(strings.Join(maps, "\n"))
	section("built-in: cloud storage buckets (S3 / Azure / GCS)")
	bl := make([]string, 0, len(buckets))
	for b := range buckets {
		bl = append(bl, b)
	}
	sort.Strings(bl)
	fmt.Println(strings.Join(bl, "\n"))
	return nil
}

func cmdAnalyze(args []string) error {
	set := newSet("analyze", "analyze [flags] <dir>")
	var c common
	c.regVerbose(set)
	noExt := set.Bool("noext", false, "skip all optional external tools; run built-in checks only")
	urlsFile := set.String("u", "", "text file containing discovered JavaScript URLs (used by LinkFinder)")
	linkFinder := set.String("linkfinder", "", "path to LinkFinder's linkfinder.py (or set LINKFINDER_SCRIPT)")
	linkFinderPython := set.String("linkfinder-python", "", "Python interpreter for LinkFinder (or set LINKFINDER_PYTHON)")
	pos, err := parse(set, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		set.Usage()
		return errors.New("need exactly one <dir>")
	}
	return analyze(&c, pos[0], *noExt, *urlsFile, *linkFinder, *linkFinderPython)
}

// ---------- all ----------

func cmdAll(args []string) error {
	set := newSet("all", "all [flags] (<target> | -t targets.txt) [route...]")
	var c common
	c.regNet(set)
	var routes, extra multi
	tf := set.String("t", "", "file with targets, one per line ('-' = stdin)")
	set.Var(&routes, "r", "extra route to scan on every target (repeatable)")
	set.Var(&extra, "x", "extra regex to exclude when cleaning (repeatable)")
	workers := set.Int("c", 8, "concurrent downloads")
	noExt := set.Bool("noext", false, "skip all optional external tools")
	linkFinder := set.String("linkfinder", "", "path to LinkFinder's linkfinder.py (or set LINKFINDER_SCRIPT)")
	linkFinderPython := set.String("linkfinder-python", "", "Python interpreter for LinkFinder (or set LINKFINDER_PYTHON)")
	pos, err := parse(set, args)
	if err != nil {
		return err
	}
	targets, rts, err := targetsAndRoutes(*tf, pos, routes)
	if err != nil {
		set.Usage()
		return err
	}
	failed := 0
	for _, t := range targets {
		if len(targets) > 1 {
			fmt.Printf("\n##### %s #####\n", t)
		}
		if err := allOne(&c, t, rts, extra, *workers, *noExt, *linkFinder, *linkFinderPython); err != nil {
			warn("%s: %v", t, err)
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d target(s) failed", failed, len(targets))
	}
	return nil
}

func allOne(c *common, target string, routes, extra []string, workers int, noExt bool, linkFinderScript, linkFinderPython string) error {
	list, err := discover(c, target, routes, "")
	if err != nil {
		return err
	}
	if err := clean(c, list, false, extra); err != nil {
		return err
	}
	dir, err := fetch(c, list, "", workers)
	if err != nil {
		return err
	}
	return analyze(c, dir, noExt, list, linkFinderScript, linkFinderPython)
}

// ---------- main ----------

func usage() {
	fmt.Fprintf(os.Stderr, `jsanaliz %s - minimal JS recon toolkit

Usage: jsanaliz <command> [flags] [args]

Commands:
  discover <target> [route...]   find JS URLs (HTML, Next.js manifests, katana)
                                 or: discover -t targets.txt [route...]
  clean    <file>                drop CDN/analytics/extension noise, dedupe
  fetch    <urls.txt>            download every URL into a directory
  analyze  <dir> [-u urls.txt]  endpoints, secrets, source maps, cloud buckets
  all      <target> [route...]   run the whole pipeline (also supports -t targets.txt)

Common flags: -v verbose, -timeout, -A user-agent, -H header, -k insecure
Run 'jsanaliz <command> -h' for command flags.

Example:
  jsanaliz discover -v example.com /login /dashboard
  jsanaliz discover -t targets.txt -v        # one all_js_urls_<host>.txt per target
  jsanaliz all -t targets.txt > report.txt
  cat targets.txt | jsanaliz discover -t -
  jsanaliz clean -x 'cdn\.vendor\.com' all_js_urls_example.com.txt
  jsanaliz fetch -c 16 all_js_urls_example.com.txt
  jsanaliz analyze js_downloads_example.com -u all_js_urls_example.com.txt
`, version)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmds := map[string]func([]string) error{
		"discover": cmdDiscover, "clean": cmdClean, "fetch": cmdFetch,
		"analyze": cmdAnalyze, "all": cmdAll,
	}
	switch os.Args[1] {
	case "-h", "--help", "help":
		usage()
		return
	case "version", "-version", "--version":
		fmt.Println(version)
		return
	}
	fn, ok := cmds[os.Args[1]]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err := fn(os.Args[2:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		warn("%v", err)
		os.Exit(1)
	}
}
