// Command redme-shield is the Redme Shield CLI for Go projects.
//
//	go get github.com/ai3inc/redme-shield/go/v7@latest
//	go run github.com/ai3inc/redme-shield/go/v7/cmd/redme-shield@latest init
//
// Commands: init [--offline], status, doctor [--json] [--offline], selftest, crawlers [list | check <ip> [--dns]].
// Standard library only. The pairing protocol, the way .env is written and the messages are the same as in the
// Node.js CLI (npx redme-shield) and the Python CLI (python -m redme_shield). Secrets are written to .env and
// never printed.
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	redmeshield "github.com/ai3inc/redme-shield/go/v7"
)

const (
	defaultBase = "https://redme.ai"
	modulePath  = "github.com/ai3inc/redme-shield/go/v7"
	symlinkNote = ".env is a symbolic link and was left untouched. Set the values in the file it points to."
	writeFailed = "Could not write .env; the new key was not stored. Create a key in the console and set it yourself."
	proDir      = "redme-shield-pro"
	proMaxBytes = 8 * 1024 * 1024
	envLoadNote = "The engine reads REDME_SHIELD_* from the process environment, not from .env: load the file before starting (`set -a; . ./.env; set +a`, systemd EnvironmentFile=, github.com/joho/godotenv), or set the same names on your platform."
)

const (
	tagline     = "open-source AI hacking shield"
	offlineName = "Redme Shield (MIT Open-Source Edge)"
)

var (
	version = redmeshield.SDKVersion
	self    = "go run " + modulePath + "/cmd/redme-shield@v" + redmeshield.SDKVersion
)

var envKeys = []string{
	"REDME_SHIELD_URL", "REDME_SHIELD_KEY_ID", "REDME_SHIELD_SECRET", "REDME_SHIELD_SEED", "REDME_SHIELD_MODE", "REDME_SHIELD_MIRAGE", "REDME_SHIELD_DISABLED",
	"REDME_SHIELD_TRUSTED_PROXIES", "REDME_SHIELD_CLIENT_IP_HEADER", "REDME_SHIELD_TRUST_PROXY_HOPS", "REDME_SHIELD_ALLOW_PATHS",
	"REDME_SHIELD_ALLOW_IPS", "REDME_SHIELD_SBOM", "REDME_SHIELD_TEST_TOKEN", "REDME_SHIELD_LISTS_MAX_STALE_MS", "REDME_SHIELD_REQUIRE_SIGNED_LISTS",
	"REDME_SHIELD_CRAWLERS", "REDME_SHIELD_CRAWLERS_FILE", "REDME_SHIELD_CRAWLER_DOMAINS", "REDME_SHIELD_QUARANTINE_WIDEN",
	"REDME_SHIELD_POLICY", "REDME_SHIELD_DLP", "REDME_SHIELD_MAZE", "REDME_SHIELD_FLEET", "REDME_SHIELD_QUARANTINE_SCOPE",
}

var proxyGuide = []string{
	"No proxy (clients connect straight to the app): nothing to set. The socket address is used.",
	"Exactly one reverse proxy / load balancer on a private address that appends X-Forwarded-For (nginx, AWS ALB, a Kubernetes ingress) and NO CDN or other proxy in front of it: REDME_SHIELD_TRUST_PROXY_HOPS=1",
	"Two or more of your own private-address proxies in a row, each appending the address it saw, with no CDN and nothing in front that rewrites source addresses (SNAT, Docker bridge, externalTrafficPolicy: Cluster): REDME_SHIELD_TRUSTED_PROXIES=private",
	"Cloudflare straight to the app: REDME_SHIELD_TRUSTED_PROXIES=<ranges from https://www.cloudflare.com/ips/> and REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip",
	"Cloudflare in front of a load balancer (ALB, nginx): REDME_SHIELD_TRUSTED_PROXIES=private,<Cloudflare ranges> and REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip (the header is then taken only from requests that came through those ranges)",
	"Managed platforms that hand the app one client-address header (see the platform docs for its name): REDME_SHIELD_CLIENT_IP_HEADER=<that header>. Then check shield.stats().warnings in the running app.",
	"In every case: let only your CDN / proxy reach the origin (firewall or security group), and make the proxy append to or overwrite X-Forwarded-For (nginx: proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;). A client-address header declared without proxy ranges, and REDME_SHIELD_TRUST_PROXY_HOPS of 2 or more, trust whoever can connect to the proxy in front of the app — someone who reaches it directly can name any address as the client.",
}

// ---- helpers shared in behaviour with the Node.js and Python CLIs (tests/cli_vectors.json) -----------------------------

var (
	slugScopeRx = regexp.MustCompile(`^@[^/]+/`)
	slugBadRx   = regexp.MustCompile(`[^a-z0-9-]+`)
	slugOKRx    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,38}$`)
	envLineRx   = regexp.MustCompile(`^[ \t]*([A-Z0-9_]+)[ \t]*=`)
	envKeyRx    = regexp.MustCompile(`^[A-Z0-9_]+$`)
	seedRx      = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?REDME_SHIELD_SEED[ \t]*=[ \t]*[^ \t\r\n]`)
	keyIDValRx  = regexp.MustCompile(`^[A-Za-z0-9_-]{4,128}$`)
	secretValRx = regexp.MustCompile(`^[A-Za-z0-9_-]{16,256}$`)
	printableRx = regexp.MustCompile(`^[\x21-\x7e]+$`)
	exportRx    = regexp.MustCompile(`^export[ \t]+`)
	keyIDRx     = regexp.MustCompile(`^sk_[a-z0-9-]{2,40}_[0-9a-f]{12}$`)
	hopsRx      = regexp.MustCompile(`^[1-9]\d?$`)
	gitEnvRx    = regexp.MustCompile(`(?m)^\s*/?\.env\*?\s*$`)
	sdkVerRx    = regexp.MustCompile(`SDKVersion\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"`)
	canaryRx    = regexp.MustCompile(`[a-z][a-z0-9]{3}_[0-9a-f]{32}`)
)

func sanitizeSlug(raw string) string {
	if raw == "" {
		raw = "web-app"
	}
	s := strings.ToLower(raw)
	s = slugScopeRx.ReplaceAllString(s, "")
	s = slugBadRx.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if len(s) > 38 {
		s = s[:38]
	}
	if slugOKRx.MatchString(s) && !strings.HasPrefix(s, "e2e") {
		return s
	}
	return "web-app"
}

// printable: text that came from the network is printed without control characters.
func printable(v string, limit int) string {
	var b strings.Builder
	for _, r := range v {
		if r >= 0x20 && r <= 0x7e {
			b.WriteRune(r)
		}
	}
	s := b.String()
	if len(s) > limit {
		s = s[:limit]
	}
	return s
}

// checkBaseURL: the pairing server is https, or http on this machine only (used by tests). Returns the origin.
func checkBaseURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Scheme == "" {
		return "", errors.New("The server URL is not a URL.")
	}
	host := strings.ToLower(u.Hostname())
	local := host == "127.0.0.1" || host == "localhost" || host == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return "", errors.New("The server URL must start with https:// (http:// is accepted for localhost only).")
	}
	if u.User != nil {
		return "", errors.New("The server URL must not contain credentials.")
	}
	port := u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return u.Scheme + "://" + host, nil
}

// lockPairedURL: the URL written to .env stays on the origin the pairing was started with.
func lockPairedURL(base, paired string) string {
	if paired != "" {
		a, errA := checkBaseURL(paired)
		b, errB := checkBaseURL(base)
		if errA == nil && errB == nil && a == b {
			return b
		}
	}
	return base
}

func cleanEnvVal(v string) string {
	return strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "", "\x00", "", `"`, "", "$", "", `\`, "", "`", "").Replace(v))
}

type kv struct{ k, v string }

// upsertEnvText is the new content of .env: lines that set one of the keys are replaced, the other keys are appended
// under a "# Redme Shield" comment, everything else is kept as it was. exists is false when there is no .env yet.
func upsertEnvText(text string, exists bool, pairs []kv) string {
	var lines []string
	if exists {
		lines = strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	}
	done := map[string]bool{}
	want := map[string]string{}
	for _, p := range pairs {
		want[p.k] = p.v
	}
	out := make([]string, 0, len(lines)+len(pairs)+2)
	for _, ln := range lines {
		if m := envLineRx.FindStringSubmatch(ln); m != nil {
			if v, ok := want[m[1]]; ok && !done[m[1]] {
				done[m[1]] = true
				out = append(out, m[1]+`="`+cleanEnvVal(v)+`"`)
				continue
			}
		}
		out = append(out, ln)
	}
	var rest []kv
	for _, p := range pairs {
		if !done[p.k] {
			rest = append(rest, p)
		}
	}
	if len(rest) > 0 {
		if len(out) > 0 && strings.Trim(out[len(out)-1], " \t\r\f\v") != "" {
			out = append(out, "")
		}
		out = append(out, "# Redme Shield")
		for _, p := range rest {
			if envKeyRx.MatchString(p.k) {
				out = append(out, p.k+`="`+cleanEnvVal(p.v)+`"`)
			}
		}
	}
	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
}

func envIgnored(envPath string) bool {
	abs, err := filepath.Abs(envPath)
	if err != nil {
		return false
	}
	raw, _, err := readRegular(filepath.Join(filepath.Dir(abs), ".gitignore"), true, 0)
	if err != nil {
		return false
	}
	for _, r := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		switch strings.TrimSpace(r) {
		case ".env", "/.env", ".env*", "/.env*", "*.env", ".env.*":
			return true
		}
	}
	return false
}

// renameFile is os.Rename; tests replace it to see what happens where a rename is not possible.
var renameFile = os.Rename

// tempCreated is called with the name of the temporary file as soon as it exists; tests replace it to put something else
// in its place at that moment.
var tempCreated = func(string) {}

// readRegular reads a regular file through one descriptor, so that what was checked is what is read: a pipe or a device
// is refused without waiting for it, and a link is refused unless follow is set (where the system cannot say that at
// open time, the file opened must be the one that was looked at). With limit above 0 a larger file is refused, however
// it grew after it was looked at. The returned FileInfo is that of the file read.
func readRegular(path string, follow bool, limit int64) ([]byte, os.FileInfo, error) {
	flags := os.O_RDONLY | nonBlock
	var lst os.FileInfo
	if !follow {
		flags |= noFollow
		var err error
		if lst, err = os.Lstat(path); err != nil {
			return nil, nil, err
		}
		if !lst.Mode().IsRegular() {
			return nil, nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
		}
	}
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() || (lst != nil && !os.SameFile(lst, st)) {
		return nil, nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	if limit > 0 && st.Size() > limit {
		return nil, nil, fmt.Errorf("%s is larger than %d bytes", filepath.Base(path), limit)
	}
	var r io.Reader = f
	if limit > 0 {
		r = io.LimitReader(f, limit+1)
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, nil, err
	}
	if limit > 0 && int64(len(raw)) > limit {
		return nil, nil, fmt.Errorf("%s is larger than %d bytes", filepath.Base(path), limit)
	}
	return raw, st, nil
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// replaceFile replaces a regular file (or creates it) with data, never writing through a link. The content goes to a
// temporary file in the same folder and is renamed over the old one, so a failure half-way cannot lose what the file
// held. A new file gets newMode; an existing one keeps its mode and its owner and group (copied from the old file; a
// user who may not hand the file to its owner rewrites it in place instead). Where a rename is not possible (a single
// file mounted into a container) or the folder cannot be written by this user, the file is rewritten in place: it is
// not cut first, the new content is written over the old one and a failure puts the old bytes back. When the
// temporary file cannot be written for any other reason (no space left, a quota, an I/O error) the existing file is
// left exactly as it was and the error is returned.
//
// st is the file the new content was made from, as its open descriptor described it when it was read (nil: there was
// no file). Mode, owner and group are taken from it and from nothing else: the path is not asked a second time, so a
// file put there in the meantime cannot lend its owner or mode to the new content.
func replaceFile(dest string, data []byte, newMode os.FileMode, st os.FileInfo) error {
	exists := st != nil
	if exists && !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", filepath.Base(dest))
	}
	tmp := dest + ".tmp." + strconv.Itoa(os.Getpid()) + "." + randHex(4)
	renamed, inPlace, err := func() (bool, bool, error) {
		f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, newMode)
		if err != nil {
			// Only a folder this user may not write to (or a read-only one) is a reason to rewrite the file in place.
			return false, exists && (errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EROFS)), err
		}
		defer os.Remove(tmp) // nothing left behind (a no-op once it was renamed)
		tempCreated(tmp)
		// Everything that is done to the temporary file is done through the descriptor it was created with: a name that
		// was given to something else in the meantime (a link to another file) is not followed.
		_, err = f.Write(data)
		if err == nil {
			_ = f.Sync()
		}
		kept := true
		var tfi os.FileInfo
		if err == nil && exists {
			uid, gid, _, known := fileOwner(st)
			if known {
				if f.Chown(uid, gid) != nil {
					_ = f.Chown(-1, gid)
				}
			}
			_ = f.Chmod(st.Mode().Perm())
		}
		if err == nil {
			tfi, err = f.Stat()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return false, false, err
		}
		if now, e := os.Lstat(tmp); e != nil || !os.SameFile(now, tfi) {
			return false, false, fmt.Errorf("the temporary file for %s was replaced while it was written", filepath.Base(dest))
		}
		if exists {
			uid, gid, links, known := fileOwner(st)
			if known {
				tu, tg, _, _ := fileOwner(tfi)
				kept = tu == uid && tg == gid && links <= 1
			}
			if !kept {
				if w, e := os.OpenFile(dest, os.O_WRONLY|noFollow, 0); e == nil {
					w.Close()
				} else {
					kept = true // not writable in place: replace it
				}
			}
		}
		if !kept {
			return false, true, nil
		}
		if rerr := renameFile(tmp, dest); rerr != nil {
			return false, exists, rerr
		}
		return true, false, nil
	}()
	if renamed {
		return nil
	}
	if !exists || !inPlace {
		return err
	}
	return rewriteInPlace(dest, data, st)
}

// rewriteInPlace writes data over an existing file without cutting it first: the bytes from the first one that
// differs are written, the length is set, and a failure puts the old bytes back. With old given, the file opened must
// be that one: a file put in its place since it was read is not written.
func rewriteInPlace(dest string, data []byte, old os.FileInfo) error {
	// One descriptor, opened without following a link, for what is read and what is written.
	f, err := os.OpenFile(dest, os.O_RDWR|noFollow|nonBlock, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", filepath.Base(dest))
	}
	if old != nil && !os.SameFile(old, st) {
		return fmt.Errorf("%s was replaced while it was updated", filepath.Base(dest))
	}
	orig, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	same := 0
	for same < len(orig) && same < len(data) && orig[same] == data[same] {
		same++
	}
	werr := func() error {
		if _, e := f.WriteAt(data[same:], int64(same)); e != nil {
			return e
		}
		if len(data) < len(orig) {
			if e := f.Truncate(int64(len(data))); e != nil {
				return e
			}
		}
		return f.Sync()
	}()
	if werr != nil {
		_, _ = f.WriteAt(orig[same:], int64(same)) // the old bytes (if they cannot be put back either, there is nothing more to do)
		_ = f.Truncate(int64(len(orig)))
		return werr
	}
	return nil
}

// checkEnvWritable says whether .env can be updated here, asked before anything is issued: "ok", "symlink" or
// "refused" with a short reason.
func checkEnvWritable(envPath string) (kind, why string) {
	st, err := os.Lstat(envPath)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "refused", "cannot be read"
	}
	if exists && st.Mode()&os.ModeSymlink != 0 {
		return "symlink", ""
	}
	if exists && !st.Mode().IsRegular() {
		return "refused", "not a regular file"
	}
	if exists {
		f, e := os.Open(envPath)
		if e != nil {
			return "refused", "cannot be read"
		}
		f.Close()
	}
	probe := envPath + ".tmp." + strconv.Itoa(os.Getpid()) + "." + randHex(4)
	if f, e := os.OpenFile(probe, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); e == nil {
		f.Close()
		os.Remove(probe)
		return "ok", ""
	}
	if exists {
		if f, e := os.OpenFile(envPath, os.O_WRONLY|noFollow, 0); e == nil {
			f.Close()
			return "ok", ""
		}
	}
	return "refused", "cannot be written"
}

// upsertEnvFile writes keys into .env. state is "written" (a new file gets mode 0600; an existing one keeps its mode,
// owner and group, and a note says when others can read it) or "symlink" (left untouched). A write error is returned.
// .gitignore is never edited.
func upsertEnvFile(envPath string, pairs []kv) (state string, notes []string, err error) {
	if lst, e := os.Lstat(envPath); e == nil && lst.Mode()&os.ModeSymlink != 0 {
		return "symlink", nil, nil
	}
	// Content, mode and owner of the existing file all come from the one descriptor it is read through.
	text := ""
	mode := os.FileMode(0o600)
	raw, old, rerr := readRegular(envPath, false, 0)
	if rerr != nil {
		if !errors.Is(rerr, os.ErrNotExist) {
			return "", nil, rerr
		}
		old = nil
	}
	exists := old != nil
	if exists {
		text = string(raw)
		mode = old.Mode().Perm()
	}
	if err = replaceFile(envPath, []byte(upsertEnvText(text, exists, pairs)), 0o600, old); err != nil {
		return "", nil, err
	}
	if exists && mode&0o044 != 0 && runtime.GOOS != "windows" {
		notes = append(notes, fmt.Sprintf(".env can be read by other users on this machine (mode %o); its mode was left as it was. Consider chmod 600 .env.", mode))
	}
	if !envIgnored(envPath) {
		notes = append(notes, ".env is not listed in .gitignore here. Add it before you commit (this tool does not edit .gitignore).")
	}
	return "written", notes, nil
}

// ensureSeed writes REDME_SHIELD_SEED once; an existing value is never replaced or printed.
func ensureSeed(envPath string) (state string, notes []string) {
	if os.Getenv("REDME_SHIELD_SEED") != "" {
		return "environment", nil
	}
	if raw, _, err := readRegular(envPath, true, 0); err == nil && seedRx.Match(raw) {
		return "present", nil
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "failed", nil
	}
	st, notes, err := upsertEnvFile(envPath, []kv{{"REDME_SHIELD_SEED", hex.EncodeToString(b)}})
	if err != nil {
		return "failed", nil
	}
	if st == "symlink" {
		return "symlink", nil
	}
	return "created", notes
}

func formatCloudTier(raw string) string {
	t := strings.ToLower(raw)
	switch {
	case strings.Contains(t, "ultra"), strings.Contains(t, "plus"):
		return "Redme Shield Ultra (traces attackers and sends takedown reports)"
	case strings.Contains(t, "enterprise"):
		return "Redme Shield Ultra / Enterprise"
	case strings.Contains(t, "pro"), strings.Contains(t, "cloud"):
		return "Redme Shield Pro (live rule updates and leak protection)"
	case t == "free":
		return "Free (connected; Shield Pro and Shield Ultra add the paid features)"
	case t == "":
		return "not reported by the rule server"
	}
	// Any other plan is shown as the rule server names it: a workspace that has not paid is not called Pro.
	return raw
}

func readSmall(path string, limit int64) (string, bool) {
	raw, _, err := readRegular(path, false, limit)
	if err != nil {
		return "", false
	}
	return string(raw), true
}

type project struct {
	framework, kind, slug string
	hasMod, hasEngine     bool
}

var moduleRx = regexp.MustCompile(`(?m)^module\s+(\S+)`)

func detectProject(cwd string) project {
	p := project{framework: "Go (net/http)", kind: "nethttp", slug: filepath.Base(cwd)}
	mod, ok := readSmall(filepath.Join(cwd, "go.mod"), 512*1024)
	if !ok {
		return p
	}
	p.hasMod = true
	if m := moduleRx.FindStringSubmatch(mod); m != nil {
		p.slug = filepath.Base(m[1])
	}
	p.hasEngine = strings.Contains(mod, modulePath)
	switch {
	case strings.Contains(mod, "github.com/gin-gonic/gin"):
		p.framework, p.kind = "Go (Gin)", "gin"
	case strings.Contains(mod, "github.com/labstack/echo"):
		p.framework, p.kind = "Go (Echo)", "echo"
	case strings.Contains(mod, "github.com/gofiber/fiber"):
		p.framework, p.kind = "Go (Fiber)", "fiber"
	case strings.Contains(mod, "github.com/go-chi/chi"):
		p.framework = "Go (Chi)"
	}
	return p
}

// mountGuide: the line to add, and where. Nothing in the project is edited.
func mountGuide(kind string) (where string, lines []string) {
	imp := `import redmeshield "` + modulePath + `"`
	switch kind {
	case "gin":
		return "Gin: where the server is started (the router is an http.Handler)", []string{imp, `http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(router))`}
	case "echo":
		return "Echo: where the server is started (the router is an http.Handler)", []string{imp, `http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(e))`}
	case "fiber":
		return "Fiber: before your routes (through the net/http adaptor that ships with Fiber)", []string{imp, `app.Use(adaptor.HTTPMiddleware(redmeshield.FromEnv().Middleware))   // "github.com/gofiber/fiber/v2/middleware/adaptor"`}
	}
	return "net/http, Chi: around the handler you pass to the server", []string{imp, `http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(mux))`}
}

// ---- command line -----------------------------------------------------------------------------------------------------

type options struct {
	cmd, app, url, out, kind   string
	urlExplicit, offline, json bool
	openBrowser, dns           bool
	help, version              bool
	bad                        string
	argc                       int
	rest                       []string
}

// commands are the commands this CLI knows. Anything else is refused before a file is written or a connection is made.
var commands = map[string]bool{"init": true, "status": true, "doctor": true, "selfcheck": true, "selftest": true, "crawlers": true, "canary": true}

func parseArgs(args []string) options {
	o := options{url: os.Getenv("REDME_SHIELD_URL"), openBrowser: true, argc: len(args)}
	if o.url == "" {
		o.url = defaultBase
	}
	bad := func(msg string) {
		if o.bad == "" {
			o.bad = msg
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		switch {
		case !strings.HasPrefix(a, "-") && i == 0:
			o.cmd = a
		case a == "--standalone" || a == "--offline":
			o.offline = true
		case a == "--no-browser":
			o.openBrowser = false
		case a == "--json":
			o.json = true
		case a == "--dns":
			o.dns = true
		case a == "--app" || a == "--url" || a == "--out" || a == "--kind":
			if next == "" {
				bad("Option " + a + " needs a value.")
			} else if a == "--kind" {
				o.kind = next
			} else if a == "--app" {
				o.app = strings.ToLower(next)
			} else if a == "--url" {
				o.url, o.urlExplicit = next, true
			} else {
				o.out = next
			}
			i++
		case a == "-h" || a == "--help":
			o.help = true
		case a == "-v" || a == "-V" || a == "--version":
			o.version = true
		case strings.HasPrefix(a, "-"):
			bad("Unknown option: " + printable(a, 40) + ".")
		default:
			o.rest = append(o.rest, a)
		}
	}
	o.help = o.help || o.cmd == "help"
	o.version = o.version || o.cmd == "version"
	o.url = strings.TrimRight(o.url, "/")
	return o
}

// refusal says why the command line is not run, or returns "" when it is.
func (o options) refusal() string {
	switch {
	case o.bad != "":
		return o.bad
	case o.cmd == "" && o.argc > 0:
		return "No command given: the command comes first."
	case o.cmd != "" && !commands[o.cmd]:
		return "Unknown command: " + printable(o.cmd, 40) + "."
	}
	return ""
}

// env is what a command touches outside the file system; tests replace it.
type env struct {
	out, errw   io.Writer
	client      *http.Client
	sleep       func(time.Duration)
	now         func() time.Time
	openBrowser func(string) bool
}

func realEnv() *env {
	return &env{
		out: os.Stdout, errw: os.Stderr,
		client: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		sleep:  time.Sleep, now: time.Now, openBrowser: openBrowser,
	}
}

func (e *env) say(format string, a ...any) { fmt.Fprintf(e.out, format+"\n", a...) }

// browserCommand is the command that opens an address, by absolute path where the platform looks in the current folder
// first (Windows) or has one fixed place for it (macOS).
func browserCommand(goos, href string, getenv func(string) string) (string, []string) {
	switch goos {
	case "darwin":
		return "/usr/bin/open", []string{href}
	case "windows":
		root := getenv("SystemRoot")
		if root == "" {
			root = getenv("windir")
		}
		if root == "" {
			root = `C:\Windows`
		}
		return strings.TrimRight(root, `\/`) + `\System32\rundll32.exe`, []string{"url.dll,FileProtocolHandler", href}
	}
	return "xdg-open", []string{href}
}

func openBrowser(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	local := u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return false
	}
	name, args := browserCommand(runtime.GOOS, raw, os.Getenv)
	cmd := exec.Command(name, args...)
	if err := cmd.Start(); err != nil {
		return false
	}
	go func() { _ = cmd.Wait() }()
	return true
}

// sameOriginAddress returns the approval address the server sent when it is plain printable text on the same origin
// as the pairing server ("" otherwise): only such an address is opened in the browser, any other is shown and left to
// the person.
func sameOriginAddress(raw, base string) string {
	if len(raw) > 2048 || !printableRx.MatchString(raw) {
		return ""
	}
	a, errA := checkBaseURL(raw)
	b, errB := checkBaseURL(base)
	if errA != nil || errB != nil || a != b {
		return ""
	}
	return raw
}

// validPairedKey: what the server may hand out as a key is letters, digits, `_` and `-` within a sensible length.
func validPairedKey(keyID, secret string) bool {
	return keyIDValRx.MatchString(keyID) && secretValRx.MatchString(secret)
}

// serverSeconds is a number of seconds from a server answer: a number in (0, max], else the default.
func serverSeconds(m map[string]any, k string, dflt, limit float64) float64 {
	usable := func(f float64) bool { return !math.IsNaN(f) && !math.IsInf(f, 0) && f > 0 }
	f, ok := m[k].(float64)
	if !ok || !usable(f) {
		ok = false
		if str, isStr := m[k].(string); isStr {
			if g, err := strconv.ParseFloat(strings.TrimSpace(str), 64); err == nil && usable(g) {
				f, ok = g, true
			}
		}
	}
	if !ok {
		return dflt
	}
	if f > limit {
		return limit
	}
	return f
}

func (e *env) postJSON(target string, doc any) (int, map[string]any, error) {
	body, _ := json.Marshal(doc)
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "redme-shield-cli/"+version)
	resp, err := e.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	got := map[string]any{}
	_ = json.Unmarshal(raw, &got)
	return resp.StatusCode, got, nil
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func banner(e *env) {
	e.say("\n[Redme] Redme Shield v%s — %s", version, tagline)
	e.say("   Forged across 748,000+ weekly live AI hacking attempts · Open source → Shield Pro → Shield Ultra\n")
}

func printMountGuide(e *env, kind string) {
	where, lines := mountGuide(kind)
	e.say("\nAdd this to your application — %s:", where)
	for _, ln := range lines {
		e.say("  %s", ln)
	}
	e.say("  %s\n", envLoadNote)
}

func cmdHelp(e *env) int {
	e.say("Redme Shield CLI v%s — %s\n", version, tagline)
	e.say("Plans:")
	e.say("  Open source   $0, free forever                       Stopping common scans")
	e.say("  Shield Pro    $49/mo · $490/yr (2 months free)       Live services that handle customer data")
	e.say("  Shield Ultra  $199/mo · $1,990/yr (2 months free)    Attacks that keep coming back")
	e.say("  Latest prices: https://redme.ai")
	e.say("\nCommands (prefix each with: %s):", self)
	e.say("  init                        Write a seed to .env + pair Shield Pro / Ultra in the browser")
	e.say("  init --offline              The engine only (100%% offline, 0 keys)")
	e.say("  status                      Check the engine & .env Shield Pro / Ultra status")
	e.say("  doctor [--json] [--offline] Check install, client-IP trust, secrets, clock, rule server & overhead")
	e.say("  selftest                    Show decoy, quarantine and crawler pass-through on the engine, in-process")
	e.say("  crawlers                    List the known-crawler operators built into the engine (offline)")
	e.say("  crawlers check <ip> [--dns] Which known crawler an address belongs to (--dns: also reverse DNS)")
	e.say("  canary <label> [--kind k]   A canary to plant in your own data: key (default), bearer, session or reset")
	e.say("\nCloud connection: see https://redme.ai")
	return 0
}

func cmdInit(e *env, o options, cwd string) (int, error) {
	p := detectProject(cwd)
	slug := o.app
	if slug == "" {
		slug = p.slug
	}
	slug = sanitizeSlug(slug)
	envPath := filepath.Join(cwd, ".env")
	banner(e)
	if !o.offline {
		origin, err := checkBaseURL(o.url)
		if err != nil {
			return 1, err
		}
		o.url = origin
	}
	e.say("  ✓ Detected stack : %s (app: %s)", p.framework, slug)
	switch {
	case p.hasEngine:
		e.say("  ✓ Installed Edge : %s (Go module ready, 0 dependencies)", modulePath)
	case p.hasMod:
		e.say("  ! This module does not require the engine yet. Run: go get %s@v%s", modulePath, version)
	default:
		e.say("  ! No go.mod here: run this in the directory of your Go module, then: go get %s@v%s", modulePath, version)
	}

	// Pairing issues a key that has to be stored in .env: that is checked now, before anything is started, so that a key
	// which was issued is never lost to a write error afterwards.
	if !o.offline {
		switch kind, why := checkEnvWritable(envPath); kind {
		case "symlink":
			e.say("  ! %s", symlinkNote)
			e.say("  ! Pairing was not started: a key would have nowhere to go. Create a key in the console and set REDME_SHIELD_KEY_ID and REDME_SHIELD_SECRET in the file the link points to, or run this command where the real file is.")
			return 1, nil
		case "refused":
			e.say("  ✗ .env cannot be updated here (%s). Pairing was not started, so no key was issued. Fix the permissions of .env or of this folder, then run init again.", why)
			return 1, nil
		}
	}
	seedState, envNotes := ensureSeed(envPath)
	switch seedState {
	case "created":
		e.say("  ✓ Installation seed : REDME_SHIELD_SEED written to .env — keep it secret, use the same value on every instance")
	case "symlink":
		e.say("  ! %s REDME_SHIELD_SEED: 32+ random characters, the same on every instance.", symlinkNote)
	case "failed":
		e.say("  ! Could not write REDME_SHIELD_SEED to .env — set it yourself (32+ random characters, same on every instance).")
	}
	for _, n := range envNotes {
		e.say("  ! %s", n)
	}

	if o.offline {
		e.say("\n✓ %s is ready — 100%% Offline Mode.", offlineName)
		e.say("  Connect to Redme Cloud anytime: %s init (plans and prices: https://redme.ai)", self)
		printMountGuide(e, p.kind)
		return 0, nil
	}

	status, sess, err := e.postJSON(o.url+"/api/shield/cli/start", map[string]string{"product": slug, "stack": "go"})
	if err != nil {
		return 1, fmt.Errorf("Could not start CLI pairing (%s)", netErr(err))
	}
	if status < 200 || status > 299 {
		return 1, fmt.Errorf("Could not start CLI pairing (HTTP %d)", status)
	}
	device, pollSecret, authURL := str(sess, "device_code"), str(sess, "poll_secret"), str(sess, "authorize_url")
	if device == "" || pollSecret == "" || authURL == "" {
		return 1, errors.New("Could not start CLI pairing (unexpected answer from the server).")
	}
	e.say("\n  -> Pair with Redme Shield Pro / Ultra (Zero Copy-Paste Browser OAuth)")
	e.say("     Verification Code : %s", printable(str(sess, "user_code"), 40))
	e.say("     Authorization URL : %s", printable(authURL, 600))
	if o.openBrowser {
		if approval := sameOriginAddress(authURL, o.url); approval == "" {
			e.say("     ! The approval address is not on %s, so your browser was not opened. Open it only if you trust it.", o.url)
		} else if e.openBrowser(approval) {
			e.say(`     Opened your browser automatically — click "Authorize" once to finish.`)
		}
	}

	deadline := e.now().Add(time.Duration(serverSeconds(sess, "expires_in", 600, 1800) * float64(time.Second)))
	interval := time.Duration(serverSeconds(sess, "interval", 2, 60) * float64(time.Second))
	if interval < 1500*time.Millisecond {
		interval = 1500 * time.Millisecond
	}
	fmt.Fprint(e.out, "     Waiting for browser approval ")
	var paired map[string]any
	for e.now().Before(deadline) {
		e.sleep(interval)
		status, body, err := e.postJSON(o.url+"/api/shield/cli/poll", map[string]string{"device_code": device, "poll_secret": pollSecret})
		if err != nil {
			fmt.Fprintln(e.out)
			return 1, fmt.Errorf("Pairing was interrupted (%s)", netErr(err))
		}
		if status == 404 || status == 410 {
			fmt.Fprintln(e.out)
			return 1, errors.New("CLI pairing session expired.")
		}
		if status >= 300 && status < 400 {
			fmt.Fprintln(e.out)
			return 1, fmt.Errorf("The server answered the pairing request with a redirect, which is not followed (HTTP %d).", status)
		}
		if str(body, "status") == "approved" && str(body, "key_id") != "" && str(body, "secret") != "" {
			if !validPairedKey(str(body, "key_id"), str(body, "secret")) {
				fmt.Fprintln(e.out)
				return 1, errors.New("The server sent a key in a format this release does not accept, so nothing was written. Create a key in the console and set REDME_SHIELD_KEY_ID and REDME_SHIELD_SECRET yourself.")
			}
			paired = body
			break
		}
		fmt.Fprint(e.out, ".")
	}
	fmt.Fprintln(e.out)
	if paired == nil {
		return 1, errors.New("Timed out waiting for browser authorization.")
	}

	safeURL := lockPairedURL(o.url, str(paired, "url"))
	state, notes, err := upsertEnvFile(envPath, []kv{{"REDME_SHIELD_URL", safeURL}, {"REDME_SHIELD_KEY_ID", str(paired, "key_id")}, {"REDME_SHIELD_SECRET", str(paired, "secret")}})
	if err != nil {
		return 1, errors.New(writeFailed)
	}
	if state == "symlink" {
		e.say("\n  ! %s", symlinkNote)
		e.say("    REDME_SHIELD_URL=%s  REDME_SHIELD_KEY_ID=%s  REDME_SHIELD_SECRET=<create a new key in the console; this one was not stored>", safeURL, printable(str(paired, "key_id"), 80))
		return 1, nil
	}
	seen := map[string]bool{}
	for _, n := range envNotes {
		seen[n] = true
	}
	for _, n := range notes {
		if !seen[n] {
			e.say("  ! %s", n)
		}
	}
	e.say("\n[Redme] Paired with Redme Cloud — Zero Copy-Paste")
	e.say("  • Active Plan : %s", formatCloudTier(printable(str(paired, "brain_tier"), 40)))
	e.say("  • Key ID     : %s", printable(str(paired, "key_id"), 80))
	e.say("  • Secret     : written to .env (not shown)")
	e.say("  • Live SOC   : %s/app?tab=shield", safeURL)
	offerProEngine(e, paired["pro_engine"], o.url, cwd)
	printMountGuide(e, p.kind)
	return 0, nil
}

// ---- the Pro engine of a workspace on a paid plan -----------------------------------------------------------------------

type proFile struct {
	version, name, url, sha256 string
	size                       int64
}

var (
	oldModuleRx  = regexp.MustCompile(`redme-shield/go/v[2-6]\b`)
	proVersionRx = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	proNameRx    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,119}$`)
	sha256Rx     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// proEngineFile is the Go file of the Pro engine a paired server offers; false when the offer has none or describes it in
// a form this release does not accept: a plain file name, an address on base itself, a size and a SHA-256.
func proEngineFile(offer any, base string) (proFile, bool) {
	doc, _ := offer.(map[string]any)
	files, _ := doc["files"].(map[string]any)
	f, _ := files["go"].(map[string]any)
	size, _ := f["size"].(float64)
	p := proFile{version: str(doc, "version"), name: str(f, "name"), url: sameOriginAddress(str(f, "url"), base), sha256: str(f, "sha256"), size: int64(size)}
	ok := proVersionRx.MatchString(p.version) && proNameRx.MatchString(p.name) && strings.HasSuffix(p.name, ".tar.gz") && p.url != "" &&
		sha256Rx.MatchString(p.sha256) && size >= 1 && size <= proMaxBytes && float64(p.size) == size
	return p, ok
}

// fetchProEngine downloads that file, checks it, and writes it to redme-shield-pro/ of the project. On an error, which is
// also a file that is not the one described, nothing is written.
func fetchProEngine(e *env, f proFile, cwd string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, f.url, nil)
	if err != nil {
		return "", errors.New("the address cannot be used")
	}
	req.Header.Set("User-Agent", "redme-shield-cli/"+version)
	client := *e.client // the same client (it follows no redirect), with time for a larger file
	client.Timeout = 60 * time.Second
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New(netErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, f.size+1))
	if err != nil {
		return "", errors.New(netErr(err))
	}
	if int64(len(data)) > f.size {
		return "", errors.New("the file is larger than announced")
	}
	if sum := sha256.Sum256(data); int64(len(data)) != f.size || hex.EncodeToString(sum[:]) != f.sha256 {
		return "", errors.New("the file does not match its SHA-256")
	}
	dir := filepath.Join(cwd, proDir)
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return "", errors.New("the folder " + proDir + " cannot be created")
	}
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
		return "", errors.New(proDir + " is not a folder")
	}
	dest := filepath.Join(dir, f.name)
	st, err := os.Lstat(dest)
	if err != nil {
		st = nil
	}
	if err := replaceFile(dest, data, 0o644, st); err != nil {
		return "", errors.New("the file cannot be written")
	}
	return proDir + "/" + f.name, nil
}

// offerProEngine gives a workspace on a paid plan the engine that has the features of the plan. Nothing here undoes the
// pairing: when it does not work out, the open-source engine goes on protecting the app and the reason is printed.
func offerProEngine(e *env, offer any, base, cwd string) {
	if offer == nil {
		return
	}
	again := fmt.Sprintf("Get it in the console (%s/app?tab=shield), or run %s init again.", base, self)
	f, ok := proEngineFile(offer, base)
	if !ok {
		e.say("\n  ! Your plan includes the Redme Shield Pro engine, but its download was not described in a form this release accepts. %s", again)
		return
	}
	rel, err := fetchProEngine(e, f, cwd)
	if err != nil {
		e.say("\n  ! The Redme Shield Pro engine was not downloaded (%s). The features of your plan are not active yet. %s", printable(err.Error(), 120), again)
		return
	}
	e.say("\n  ✓ Redme Shield Pro engine %s : %s (%d KB, SHA-256 checked)", f.version, rel, (f.size+512)/1024)
	e.say("    Commit this file, and copy the folder %s/ in your Dockerfile before the dependencies are installed. It replaces the open-source package; your code stays the same.", proDir)
	if mod, _ := readSmall(filepath.Join(cwd, "go.mod"), 256*1024); oldModuleRx.MatchString(mod) {
		e.say("    ! go.mod names an older version of the engine. Change the import in your code to %s first: the Pro engine takes the place of that path only.", modulePath)
	}
	e.say("    Install it:")
	e.say("      tar -xzf %s -C %s", rel, proDir)
	e.say("      go mod edit -replace=%s=./%s/go-%s && go mod tidy", modulePath, proDir, f.version)
}

// netErr names a network failure without repeating the URL (which the user typed) or any payload.
func netErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		err = ue.Err
	}
	return printable(err.Error(), 80)
}

func cmdStatus(e *env, cwd string) int {
	p := detectProject(cwd)
	banner(e)
	txt, _ := readSmall(filepath.Join(cwd, ".env"), 1024*1024)
	hasKey := regexp.MustCompile(`(?m)^REDME_SHIELD_KEY_ID=`).MatchString(txt) && regexp.MustCompile(`(?m)^REDME_SHIELD_SECRET=`).MatchString(txt)
	e.say("  Stack       : %s", p.framework)
	if p.hasEngine {
		e.say("  Edge Engine : ✓ Installed (Go module: %s)", modulePath)
	} else {
		e.say("  Edge Engine : Not installed yet")
	}
	if hasKey {
		e.say("  Pro / Ultra : ✓ Paired in .env\n")
	} else {
		e.say("  Pro / Ultra : Offline MIT mode (run '%s init' to pair Shield Pro / Ultra)\n", self)
	}
	return 0
}

// ---- engine, in-process (no socket) -----------------------------------------------------------------------------------

type nullWriter struct {
	h      http.Header
	status int
	body   bytes.Buffer
}

func (w *nullWriter) Header() http.Header         { return w.h }
func (w *nullWriter) WriteHeader(code int)        { w.status = code }
func (w *nullWriter) Write(b []byte) (int, error) { return w.body.Write(b) }

type probe struct {
	s      *redmeshield.Shield
	h      http.Handler
	passed bool
}

func newProbe(o redmeshield.Options) *probe {
	p := &probe{s: redmeshield.NewWithOptions(o)}
	p.h = p.s.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { p.passed = true }))
	return p
}

// hit sends one request through the middleware. status 0 = it reached the application.
func (p *probe) hit(path, ip string, header map[string]string) (status int, body string) {
	r, _ := http.NewRequest(http.MethodGet, "http://app.example.com"+path, nil)
	r.RemoteAddr = ip + ":40000"
	if strings.Contains(ip, ":") {
		r.RemoteAddr = "[" + ip + "]:40000"
	}
	r.RequestURI = path
	for k, v := range header {
		r.Header.Set(k, v)
	}
	w := &nullWriter{h: http.Header{}}
	p.passed = false
	p.h.ServeHTTP(w, r)
	if p.passed {
		return 0, ""
	}
	if w.status == 0 {
		w.status = 200
	}
	return w.status, w.body.String()
}

// withoutShieldEnv runs fn with REDME_SHIELD_* unset (and quiet), then restores the environment.
func withoutShieldEnv(fn func()) {
	saved := map[string]string{}
	for _, kvp := range os.Environ() {
		if k, v, ok := strings.Cut(kvp, "="); ok && strings.HasPrefix(k, "REDME_SHIELD_") {
			saved[k] = v
			os.Unsetenv(k)
		}
	}
	os.Setenv("REDME_SHIELD_QUIET", "1")
	defer func() {
		os.Unsetenv("REDME_SHIELD_QUIET")
		for k, v := range saved {
			os.Setenv(k, v)
		}
	}()
	fn()
}

type check struct {
	name string
	ok   bool
}

type perf struct {
	n         int
	p50, p99  float64
	checks    []check
	refused   []string
	snapshot  string
	operators int
}

func overhead(crawlerDomains []string) (out perf) {
	withoutShieldEnv(func() {
		p := newProbe(redmeshield.Options{})
		ua := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
		reqs := make([]*http.Request, 512)
		for i := range reqs {
			r, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://app.example.com/api/orders?id=%d", i), nil)
			r.RemoteAddr = fmt.Sprintf("198.51.%d.%d:40000", i>>8, i&255)
			r.Header.Set("User-Agent", ua)
			r.Header.Set("Cookie", "sid=abc")
			reqs[i] = r
		}
		w := &nullWriter{h: http.Header{}}
		for i := 0; i < 20000; i++ {
			p.h.ServeHTTP(w, reqs[i&511])
		}
		const n = 50000
		t := make([]float64, n)
		for i := 0; i < n; i++ {
			t0 := time.Now()
			p.h.ServeHTTP(w, reqs[i&511])
			t[i] = float64(time.Since(t0).Nanoseconds()) / 1000
		}
		sort.Float64s(t)
		st, body := p.hit("/.env", "203.0.113.10", nil)
		out.checks = append(out.checks, check{"decoy path answers with a canary", st == 200 && canaryRx.MatchString(body)})
		st, _ = p.hit("/api/orders", "198.51.100.7", nil)
		out.checks = append(out.checks, check{"ordinary request passes", st == 0})
		st, _ = p.hit("/api/orders", "203.0.113.10", nil)
		out.checks = append(out.checks, check{"prober is refused afterwards", st == 403})
		forged := p.s.MintCanary("198.51.100.8", "env")
		if len(forged) > 4 {
			forged = forged[:len(forged)-4] + "0000"
		}
		st, _ = p.hit("/api", "198.51.100.8", map[string]string{"Authorization": "Bearer " + forged})
		out.checks = append(out.checks, check{"forged canary is ignored", st == 0})
		if len(crawlerDomains) > 0 {
			out.refused = redmeshield.NewWithOptions(redmeshield.Options{AllowCrawlerDomains: crawlerDomains, CrawlerDNS: true, Logger: func(string, string) {}}).Stats().Crawlers.DNS.Refused
		}
		out.n, out.p50, out.p99 = n, round2(t[n/2]), round2(t[n*99/100])
		out.snapshot, out.operators = redmeshield.CrawlerSnapshot, len(redmeshield.CrawlerOperators())
	})
	return out
}

func round2(f float64) float64 { return float64(int64(f*100+0.5)) / 100 }

func cmdSelftest(e *env) int {
	fails := 0
	withoutShieldEnv(func() {
		p := newProbe(redmeshield.Options{})
		e.say("Redme Shield selftest (Go engine %s, in-process: no socket, no network, your application is not touched)\n", version)
		row := func(n int, what, want string, ok bool) {
			tag := "[ ok ]"
			if !ok {
				tag = "[FAIL]"
				fails++
			}
			e.say("  %s %d. %-44s -> %s", tag, n, what, want)
		}
		st, body := p.hit("/.env", "203.0.113.10", nil)
		row(1, "GET /.env   from 203.0.113.10", "200, a decoy carrying a canary", st == 200 && canaryRx.MatchString(body))
		st, _ = p.hit("/", "203.0.113.10", nil)
		row(2, "GET /       from 203.0.113.10", "403, refused: the address is quarantined", st == 403)
		st, _ = p.hit("/", "198.51.100.7", nil)
		row(3, "GET /       from 198.51.100.7", "reaches the application", st == 0)
		st, _ = p.hit("/.env", "66.249.66.1", nil)
		st2, _ := p.hit("/", "66.249.66.1", nil)
		row(4, "GET /.env   from 66.249.66.1 (Googlebot range)", "reaches the application: known crawlers are never given a decoy", st == 0 && st2 == 0)
		st, _ = p.hit("/.env", "127.0.0.1", nil)
		st2, _ = p.hit("/", "127.0.0.1", nil)
		row(5, "GET /.env   from 127.0.0.1, then GET /", "decoy, then the application: loopback and private addresses are never refused", st == 200 && st2 == 0)
	})
	selftestFooter(e, fails)
	if fails > 0 {
		return 1
	}
	return 0
}

func selftestFooter(e *env, fails int) {
	if fails > 0 {
		e.say("\n%d step(s) failed.", fails)
		return
	}
	e.say("\nAll steps behaved as designed.")
	e.say("Against your running application, curl from the same machine shows step 5 (a decoy every time, no 403). To see steps 1 and 2,")
	e.say("name a documentation address in the header a local proxy would add:")
	e.say("  curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:8080/.env    # 200 decoy")
	e.say("  curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:8080/        # 403")
}

// ---- doctor -----------------------------------------------------------------------------------------------------------

type setting struct{ value, from string }

func readSettings(cwd string) (map[string]setting, os.FileMode, bool) {
	out := map[string]setting{}
	known := map[string]bool{}
	for _, k := range envKeys {
		known[k] = true
	}
	var mode os.FileMode
	hasFile := false
	p := filepath.Join(cwd, ".env")
	if raw, st, err := readRegular(p, false, 1024*1024); err == nil {
		hasFile, mode = true, st.Mode().Perm()
		for _, ln := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
			eq := strings.Index(ln, "=")
			if eq < 1 {
				continue
			}
			k := exportRx.ReplaceAllString(strings.TrimSpace(ln[:eq]), "")
			if !known[k] {
				continue
			}
			v := strings.TrimSpace(ln[eq+1:])
			if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
				v = v[1 : len(v)-1]
			}
			out[k] = setting{v, ".env"}
		}
	}
	for _, k := range envKeys {
		if v := os.Getenv(k); v != "" {
			out[k] = setting{v, "environment"}
		}
	}
	return out, mode, hasFile
}

func platformHint() string {
	switch {
	case os.Getenv("VERCEL") != "":
		return "vercel"
	case os.Getenv("FLY_APP_NAME") != "":
		return "fly"
	case os.Getenv("DYNO") != "":
		return "heroku"
	case os.Getenv("K_SERVICE") != "":
		return "cloudrun"
	case os.Getenv("AWS_EXECUTION_ENV") != "" || os.Getenv("ECS_CONTAINER_METADATA_URI_V4") != "":
		return "aws"
	case os.Getenv("KUBERNETES_SERVICE_HOST") != "":
		return "kubernetes"
	}
	return ""
}

type cloudProbe struct {
	status, ms int
	skew       *int
	doc        map[string]any
	raw        []byte
	signed     *bool
	otherSig   bool
	retryAfter string
}

// planRow says what the rule server reports about the plan of the workspace and its optional policy, checked the way
// the engine checks it. Nothing is printed when the server sends neither. It returns the names of the policy sections
// the engine would apply; known is false when that is not known.
func planRow(add func(level, area, msg, fix string), c cloudProbe) (got []string, known bool) {
	signed := c.signed != nil && *c.signed
	r := redmeshield.InspectPolicy(c.raw, signed, time.Now().Unix(), -1, nil)
	if r.State == "none" {
		return nil, signed
	}
	if r.State == "unsigned" {
		add("warn", "plan", "The rule server sent plan or policy data, but the response carried no valid signature: the engine ignores it.", "")
		return nil, false
	}
	refused := map[string]string{}
	for k, v := range r.Rejected {
		refused[k] = v
	}
	if r.State != "ok" && r.State != "absent" {
		refused["policy"] = r.State
	}
	bad := []string{}
	got = []string{}
	for k, v := range refused {
		bad = append(bad, k+" ("+v+")")
	}
	for k := range r.Sections {
		got = append(got, k)
	}
	sort.Strings(bad)
	sort.Strings(got)
	plan, sections, level, tail := "not named", "none", "info", ""
	if r.Ent != nil && r.Ent.Plan != "" {
		plan = r.Ent.Plan
	}
	if len(got) > 0 {
		sections = strings.Join(got, ", ")
	}
	if len(bad) > 0 {
		level, tail = "warn", " Not applied (failed a local check): "+strings.Join(bad, ", ")+"."
	}
	add(level, "plan", "Plan: "+plan+". Policy sections received: "+sections+"."+tail, "")
	return got, true
}

func featureRows(add func(level, area, msg, fix string), get func(string) string) {
	// Settings of the commercial engine do nothing in this one, so they are said out loud.
	var set []string
	for _, k := range []string{"REDME_SHIELD_DLP", "REDME_SHIELD_MAZE"} {
		switch strings.ToLower(strings.TrimSpace(get(k))) {
		case "", "off", "0", "false", "no":
		default:
			set = append(set, k)
		}
	}
	if len(set) > 0 {
		add("warn", "features", strings.Join(set, ", ")+" is set, but this is the open-source engine, which does not have that feature.", "Run `"+self+" init` to install the Redme Shield Pro engine (Pro and Ultra plans), or remove the setting.")
	}
}

func probeCloud(e *env, base, keyID, secret string) (cloudProbe, error) {
	var c cloudProbe
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	nb := make([]byte, 16)
	if _, err := rand.Read(nb); err != nil {
		return c, err
	}
	nonce := hex.EncodeToString(nb)
	empty := sha256.Sum256(nil)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "\n" + nonce + "\nGET\n/v1/lists\n" + hex.EncodeToString(empty[:])))
	req, err := http.NewRequest(http.MethodGet, base+"/v1/lists", nil)
	if err != nil {
		return c, err
	}
	req.Header.Set("x-shield-key", keyID)
	req.Header.Set("x-shield-ts", ts)
	req.Header.Set("x-shield-nonce", nonce)
	req.Header.Set("x-shield-sig", hex.EncodeToString(mac.Sum(nil)))
	req.Header.Set("User-Agent", "redme-shield-cli-doctor")
	req.Header.Set("x-shield-caps", redmeshield.PolicyCaps())
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	started := time.Now()
	resp, err := e.client.Do(req.WithContext(ctx))
	if err != nil {
		return c, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	c.status, c.ms = resp.StatusCode, int(time.Since(started).Milliseconds())
	if d, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		s := int(time.Since(d).Round(time.Second).Seconds())
		c.skew = &s
	}
	c.retryAfter = resp.Header.Get("Retry-After")
	if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
		if rsig := resp.Header.Get("X-Shield-Resp-Sig"); rsig != "" {
			sum := sha256.Sum256(raw)
			m := hmac.New(sha256.New, []byte(secret))
			m.Write([]byte("resp\n" + nonce + "\n" + strconv.Itoa(resp.StatusCode) + "\n" + hex.EncodeToString(sum[:])))
			ok := hmac.Equal([]byte(rsig), []byte(hex.EncodeToString(m.Sum(nil))))
			c.signed = &ok
		}
		c.otherSig = resp.Header.Get("X-Shield-Sig") != ""
		c.raw = raw
		_ = json.Unmarshal(raw, &c.doc)
	}
	return c, nil
}

type row struct {
	Level string `json:"level"`
	Area  string `json:"area"`
	Msg   string `json:"msg"`
	Fix   string `json:"fix"`
}

func versionOlder(a, b string) bool {
	pa, pb := strings.SplitN(a, ".", 3), strings.SplitN(b, ".", 3)
	for i := 0; i < 3 && i < len(pa) && i < len(pb); i++ {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			return x < y
		}
	}
	return false
}

func cmdDoctor(e *env, o options, cwd string) int {
	var rows []row
	add := func(level, area, msg, fix string) { rows = append(rows, row{level, area, msg, fix}) }
	settings, mode, hasFile := readSettings(cwd)
	get := func(k string) string { return settings[k].value }

	// 1. Runtime & install
	add("ok", "runtime", "Go "+strings.TrimPrefix(runtime.Version(), "go"), "")
	p := detectProject(cwd)
	if vend, ok := readSmall(filepath.Join(cwd, "internal", "redmeshield", "redme_shield.go"), 2*1024*1024); ok {
		if m := sdkVerRx.FindStringSubmatch(vend); m == nil {
			add("warn", "install", "Engine found (internal/redmeshield/redme_shield.go) but it predates 6.1.0 (no version marker): it lacks the 6.1.0 hardening.", "Remove the copied file and use the module: go get "+modulePath+"@v"+version)
		} else if versionOlder(m[1], version) {
			add("warn", "install", "Engine "+m[1]+" (internal/redmeshield/redme_shield.go)", "This CLI ships "+version+". Upgrade the engine.")
		} else {
			add("ok", "install", "Engine "+m[1]+" (internal/redmeshield/redme_shield.go)", "")
		}
	} else if p.hasEngine {
		add("ok", "install", "Engine "+version+" (Go module)", "")
	} else {
		add("warn", "install", "No Redme Shield engine found for this go project.", "Run `go get "+modulePath+"@v"+version+"`.")
	}

	// 2. Secrets
	paired := get("REDME_SHIELD_KEY_ID") != "" && get("REDME_SHIELD_SECRET") != ""
	if hasFile {
		loose := runtime.GOOS != "windows" && mode&0o077 != 0
		// A warning, not a failure: init leaves the mode of an existing .env as it was, and an application that runs as
		// another account may need to read it.
		level, fix := "ok", ""
		if loose {
			level, fix = "warn", "chmod 600 .env (or chmod 640 and the application's group, if it runs as another account)"
		}
		add(level, "secrets", fmt.Sprintf(".env permissions %03o", mode), fix)
		gi, _ := readSmall(filepath.Join(cwd, ".gitignore"), 256*1024)
		if gitEnvRx.MatchString(gi) {
			add("ok", "secrets", ".env is git-ignored", "")
		} else {
			add("warn", "secrets", ".env is not listed in .gitignore", "Add `.env` to .gitignore.")
		}
	}
	if paired {
		add("info", "pairing", "Paired (key id from "+settings["REDME_SHIELD_KEY_ID"].from+"; secret present, not shown)", "")
	} else {
		add("info", "pairing", "Not paired: running as the offline open-source engine (no network calls).", "")
	}
	if k := get("REDME_SHIELD_KEY_ID"); k != "" && !keyIDRx.MatchString(k) {
		add("warn", "pairing", "REDME_SHIELD_KEY_ID does not look like a key id (sk_<app>_<12 hex>).", "Re-run `"+self+" init`.")
	}
	var onlyFile []string
	for _, k := range []string{"REDME_SHIELD_KEY_ID", "REDME_SHIELD_SECRET", "REDME_SHIELD_SEED"} {
		if settings[k].from == ".env" {
			onlyFile = append(onlyFile, k)
		}
	}
	if len(onlyFile) > 0 {
		add("warn", "env-load", strings.Join(onlyFile, ", ")+": set in .env but not in the environment this command runs in. The engine reads the process environment only — an application started the same way runs without these values (not paired, no seed).", envLoadNote)
	}

	seedLen := len(get("REDME_SHIELD_SEED"))
	switch {
	case seedLen >= 16:
		add("ok", "seed", "Installation seed present (from "+settings["REDME_SHIELD_SEED"].from+"; not shown): canaries survive restarts and are shared by every worker that has the same value. Planted canaries are derived from it too: to check that the running application recognises one, send it once in an Authorization header together with the QA token (REDME_SHIELD_TEST_TOKEN) and expect 403 (enforce mode; nobody is blocked for that request).", "")
	case paired:
		add("info", "seed", "No REDME_SHIELD_SEED: canaries are derived from the pairing secret (shared by every instance of this key).", "")
	default:
		msg := "No REDME_SHIELD_SEED: canary tokens are tied to one process (lost on restart, not shared between workers)."
		if seedLen > 0 {
			msg = "REDME_SHIELD_SEED is shorter than 16 characters and is ignored."
		}
		add("warn", "seed", msg, "Run `"+self+" init --offline` (writes a seed to .env) or set REDME_SHIELD_SEED to 32+ random characters, identical on every instance.")
	}

	// 3. Mode & switches
	modeS := strings.ToLower(get("REDME_SHIELD_MODE"))
	if modeS == "" {
		modeS = "enforce"
	}
	mirage := strings.ToLower(get("REDME_SHIELD_MIRAGE"))
	if mirage == "" {
		mirage = "deceive"
	}
	switch strings.ToLower(get("REDME_SHIELD_DISABLED")) {
	case "1", "true", "on", "yes":
		add("warn", "mode", "REDME_SHIELD_DISABLED is set: the middleware passes every request through.", "Unset it to re-enable protection.")
	default:
		msg := "mode=" + printable(modeS, 20) + ", mirage=" + printable(mirage, 20)
		if modeS == "observe" {
			msg += " — nothing is refused; read shield.stats().observe before switching to enforce."
		}
		add("info", "mode", msg, "")
	}
	// How far a quarantine of an IPv6 client reaches when the client holds more than a /64: named when it is not the default.
	if w := strings.ToLower(strings.TrimSpace(get("REDME_SHIELD_QUARANTINE_WIDEN"))); w != "" && w != "56" {
		switch w {
		case "48":
			add("info", "quarantine", "REDME_SHIELD_QUARANTINE_WIDEN=48: once 64 IPv6 /64s of one /48 are quarantined, the whole /48 is quarantined for the time of a quarantine, and every other client of that /48 is refused with it. The default (56) stops at the /56.", "")
		case "off":
			add("info", "quarantine", "REDME_SHIELD_QUARANTINE_WIDEN=off: every IPv6 /64 is quarantined on its own, at most 64 in one /48. The default (56) quarantines the whole /56 once 8 of its /64s are quarantined.", "")
		default:
			add("warn", "quarantine", "REDME_SHIELD_QUARANTINE_WIDEN="+printable(get("REDME_SHIELD_QUARANTINE_WIDEN"), 20)+" is not one of 48, 56 or off: the default (56) is in effect.", "Set it to 48, 56 or off, or remove it.")
		}
	}
	add("info", "rollback", "One-line rollback: REDME_SHIELD_MODE=observe (stop refusing) or REDME_SHIELD_DISABLED=1 (pass-through), then restart.", "")

	// 4. Client address trust
	hops, proxies, hdr := get("REDME_SHIELD_TRUST_PROXY_HOPS"), get("REDME_SHIELD_TRUSTED_PROXIES"), get("REDME_SHIELD_CLIENT_IP_HEADER")
	plat := platformHint()
	if hops != "" || proxies != "" || hdr != "" {
		var parts []string
		if hops != "" {
			parts = append(parts, "hops="+printable(hops, 20))
		}
		if proxies != "" {
			n := len(strings.Split(proxies, ","))
			word := "entries"
			if n == 1 {
				word = "entry"
			}
			parts = append(parts, fmt.Sprintf("trusted proxies=%d %s", n, word))
		}
		if hdr != "" {
			parts = append(parts, "header="+printable(hdr, 64))
		}
		add("ok", "client-ip", "Proxy topology declared ("+strings.Join(parts, ", ")+"): forwarded addresses are trusted only from those proxies; quarantine is strict per client.", "")
		if n, err := strconv.Atoi(hops); err == nil && n >= 2 {
			add("warn", "client-ip", "REDME_SHIELD_TRUST_PROXY_HOPS="+printable(hops, 20)+" assumes every request passed all "+printable(hops, 20)+" proxies. Anyone who can connect to the last proxy directly can forge the client address (and get a third party quarantined).", "Restrict the origin to your CDN ranges, or declare REDME_SHIELD_TRUSTED_PROXIES with those ranges instead.")
		}
		if hdr != "" && proxies == "" {
			add("warn", "client-ip", "REDME_SHIELD_CLIENT_IP_HEADER="+printable(hdr, 64)+" is honoured from any private-address peer. That is safe only if the proxy overwrites this header and nothing else can reach the app.", "Also set REDME_SHIELD_TRUSTED_PROXIES so only your CDN can supply it.")
		}
		if hops != "" && !hopsRx.MatchString(hops) {
			add("fail", "client-ip", "REDME_SHIELD_TRUST_PROXY_HOPS must be a number from 1 to 16.", "Set it to the number of proxies in front of the app.")
		}
	} else {
		fix := "Declare the topology for strict per-address quarantine — with exactly one proxy and no CDN in front of it, REDME_SHIELD_TRUST_PROXY_HOPS=1 restores the 6.0 behaviour. A running app logs a one-time \"proxy_hint\" (or \"cdn_hint\" when it sees CDN headers) once it has observed enough traffic."
		if plat != "" {
			fix += " Detected platform: " + plat + "."
		}
		add("warn", "client-ip", "Proxy topology not declared. Default in effect: the socket address is used for direct clients; behind a private-address peer, the right-most X-Forwarded-For entry (the one that proxy appended) is used; and whenever that address could be a shared proxy or CDN edge, quarantine is narrowed to the individual forwarded client so nobody else behind it is locked out. Known limit of this default: a prober can escape the LOCAL quarantine by adding a forged X-Forwarded-For entry (decoys, canary detection and paired blocklists still apply).", fix)
		if get("REDME_SHIELD_ALLOW_IPS") != "" {
			add("warn", "client-ip", "REDME_SHIELD_ALLOW_IPS is matched only against the socket address or an address attested by your own proxy hops — never against an address a client wrote into a header. Behind an undeclared CDN the allow-list will therefore not match its clients.", "Declare the topology so allow-listed clients are recognised.")
		}
		for _, line := range proxyGuide {
			add("info", "client-ip", line, "")
		}
	}

	// 5. Cloud link, clock, rule signature
	if paired && !o.offline {
		// A key is signed for the address that was set in the same place as the key: a .env in a checkout must not choose
		// where a key from the environment goes (and the other way round). --url is the person's own choice.
		keyFrom := ""
		if settings["REDME_SHIELD_KEY_ID"].from == settings["REDME_SHIELD_SECRET"].from {
			keyFrom = settings["REDME_SHIELD_SECRET"].from
		}
		urlSet, hasURL := settings["REDME_SHIELD_URL"]
		base := ""
		if o.urlExplicit {
			base = o.url
		}
		if base == "" {
			if hasURL && urlSet.from == keyFrom {
				base = urlSet.value
			} else {
				base = defaultBase
				if hasURL {
					where := "split between the environment and .env"
					switch keyFrom {
					case ".env":
						where = "in the .env file"
					case "environment":
						where = "in the environment"
					}
					add("warn", "cloud", "REDME_SHIELD_URL is set in "+urlSet.from+", but the key is "+where+": this check used "+base+". A key is only sent to an address that is set in the same place as the key.", "Set the address and the key in the same place, or pass --url.")
				}
			}
		}
		origin, err := checkBaseURL(strings.TrimRight(base, "/"))
		var c cloudProbe
		if err != nil {
			add("warn", "cloud", "Rule server address refused: "+printable(err.Error(), 200)+" Nothing was sent.", "")
		} else {
			c, err = probeCloud(e, origin, get("REDME_SHIELD_KEY_ID"), get("REDME_SHIELD_SECRET"))
		}
		if origin == "" {
			// the address was refused: nothing was asked
		} else if err != nil {
			add("warn", "cloud", "Rule server unreachable ("+netErr(err)+"). Local rules stay enforced; the engine retries with backoff.", "")
		} else {
			if c.skew != nil {
				off := *c.skew > 120 || *c.skew < -120
				if off {
					add("fail", "clock", fmt.Sprintf("Clock differs from the server by %ds", *c.skew), "Fix NTP on this host: signed requests are rejected when the clock is off.")
				} else {
					add("ok", "clock", fmt.Sprintf("Clock differs from the server by %ds", *c.skew), "")
				}
			}
			cnt := func(k string) int {
				switch v := c.doc[k].(type) {
				case []any:
					return len(v)
				case map[string]any:
					return len(v)
				}
				return 0
			}
			switch {
			case c.status == 200:
				add("ok", "cloud", fmt.Sprintf("Rule server reachable in %d ms (HTTP 200): %d addresses, %d ranges, %d decoy rules, %d agent signatures.", c.ms, cnt("ip"), cnt("cidr"), cnt("dynamic_decoys")+cnt("dynamic_prefixes"), cnt("dynamic_uas")), "")
				switch {
				case c.signed != nil && *c.signed:
					add("ok", "rule-signature", "Rule update carries a valid response signature.", "")
				case c.signed != nil:
					add("fail", "rule-signature", "Rule update carries an INVALID response signature.", "")
				default:
					add("warn", "rule-signature", unsignedNote(c.otherSig), "")
				}
				planRow(add, c)
			case c.status == 429:
				ra := ""
				if c.retryAfter != "" {
					ra = ", retry after " + printable(c.retryAfter, 12) + "s"
				}
				add("warn", "cloud", "Rule server answered 429 (rate limited"+ra+"). This is not an outage: local rules stay enforced and the engine waits.", "")
			case c.status == 401 || c.status == 403:
				add("fail", "cloud", fmt.Sprintf("Rule server rejected the credentials (HTTP %d).", c.status), "Check the key pair (or the clock, above); re-run `"+self+" init` to re-pair.")
			default:
				add("warn", "cloud", fmt.Sprintf("Rule server answered HTTP %d in %d ms. Local rules stay enforced.", c.status, c.ms), "")
			}
		}
	} else if paired {
		add("info", "cloud", "Skipped (--offline).", "")
	}
	featureRows(add, get)

	// 6. Overhead + functional self-test (the Go engine of this command, in-process, no sockets)
	var domains []string
	for _, d := range strings.Split(get("REDME_SHIELD_CRAWLER_DOMAINS"), ",") {
		if d = strings.TrimSpace(d); d != "" {
			domains = append(domains, d)
		}
	}
	pf := overhead(domains)
	for _, c := range pf.checks {
		if c.ok {
			add("ok", "self-test", c.name, "")
		} else {
			add("fail", "self-test", c.name, "")
		}
	}
	add("ok", "overhead", fmt.Sprintf("Go engine %s: p50 %v µs, p99 %v µs added per ordinary request on this machine (%d in-process calls). A running app reports its own numbers through shield.stats().overhead.", version, pf.p50, pf.p99, pf.n), "")
	if len(pf.refused) > 0 {
		add("warn", "crawlers", "REDME_SHIELD_CRAWLER_DOMAINS: ignored "+printable(strings.Join(pf.refused, "; "), 400)+". No crawler is recognised through an ignored entry.", "Use a domain you control, or the domain of a crawler operator that documents its host names.")
	}
	if pf.snapshot != "" {
		days := 0
		if t, err := time.Parse("2006-01-02", pf.snapshot); err == nil {
			days = int(time.Since(t).Hours() / 24)
		}
		file := get("REDME_SHIELD_CRAWLERS_FILE")
		switch strings.ToLower(strings.TrimSpace(get("REDME_SHIELD_CRAWLERS"))) {
		case "off", "0", "false", "no":
			add("info", "crawlers", "Known crawlers are switched off (REDME_SHIELD_CRAWLERS=off): search engines, link previews and AI crawlers are treated like any other client.", "")
		default:
			if days > 180 && file == "" {
				add("warn", "crawlers", fmt.Sprintf("The built-in crawler ranges are %d days old (snapshot of %s). A crawler that moved to new addresses since then is treated like any other client.", days, pf.snapshot), "Upgrade the package, or run `npx redme-shield crawlers update` and set REDME_SHIELD_CRAWLERS_FILE.")
			} else {
				plus := ""
				if file != "" {
					plus = ", plus REDME_SHIELD_CRAWLERS_FILE"
				}
				add("info", "crawlers", fmt.Sprintf("Known crawlers: %d operators recognised by source address (snapshot of %s%s). They are never refused, quarantined or given a decoy; `%s crawlers` lists them.", pf.operators, pf.snapshot, plus, self), "")
			}
		}
	}

	fails, warns := 0, 0
	for _, r := range rows {
		switch r.Level {
		case "fail":
			fails++
		case "warn":
			warns++
		}
	}
	if o.json {
		doc := map[string]any{"ok": fails == 0, "cli": version, "stack": "go", "fails": fails, "warns": warns, "checks": rows,
			"overhead": map[string]any{"p50Us": pf.p50, "p99Us": pf.p99, "n": pf.n}}
		enc := json.NewEncoder(e.out)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		_ = enc.Encode(doc)
	} else {
		e.say("Redme Shield doctor (CLI %s, go)\n", version)
		tag := map[string]string{"ok": "[ ok ]", "warn": "[warn]", "fail": "[FAIL]", "info": "[info]"}
		for _, r := range rows {
			e.say("%s %-14s %s", tag[r.Level], r.Area, r.Msg)
			if r.Fix != "" {
				e.say("%s-> %s", strings.Repeat(" ", 22), r.Fix)
			}
		}
		tail := "No blocking problem found."
		if fails > 0 {
			tail = "Fix the failed checks above."
		}
		e.say("\n%d failed, %d warning(s). %s", fails, warns, tail)
	}
	if fails > 0 {
		return 1
	}
	return 0
}

func unsignedNote(otherSig bool) string {
	s := "The rule update carried no response signature this release can check (HMAC, x-shield-resp-sig); without it the engine cannot tell who wrote the rules."
	if otherSig {
		s += " The server did send an x-shield-sig header; this release does not verify that format."
	}
	return s + " The engine does not apply such an update unless REDME_SHIELD_REQUIRE_SIGNED_LISTS=0 is set."
}

func cmdCrawlers(e *env, o options) int {
	sub := "list"
	if len(o.rest) > 0 {
		sub = o.rest[0]
	}
	quiet := func(string, string) {}
	switch sub {
	case "list":
		ops := redmeshield.CrawlerOperators()
		if o.json {
			enc := json.NewEncoder(e.out)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{"snapshot": redmeshield.CrawlerSnapshot, "operators": ops})
			return 0
		}
		e.say("Known crawlers — built-in snapshot of %s (recognised by source address, never by User-Agent)\n", redmeshield.CrawlerSnapshot)
		for _, op := range ops {
			src := op.URL
			if src == "" {
				src = "(snapshot only: no list file is published)"
			}
			e.say("  %-16s %5d published entries   %s", op.ID, op.Entries, src)
		}
		e.say("\nSwitch off: REDME_SHIELD_CRAWLERS=off · leave one out: REDME_SHIELD_CRAWLERS_EXCLUDE=<id,…> · newer ranges: `npx redme-shield crawlers update`.")
		return 0
	case "check":
		ip := ""
		if len(o.rest) > 1 {
			ip = o.rest[1]
		}
		file := o.out
		if file == "" {
			file = os.Getenv("REDME_SHIELD_CRAWLERS_FILE")
		}
		s := redmeshield.NewWithOptions(redmeshield.Options{Logger: quiet, CrawlerDNS: o.dns, CrawlersFile: file})
		id := s.CrawlerOf(ip)
		if o.dns {
			id = s.VerifyCrawler(ip)
		}
		switch {
		case o.json:
			var c any
			if id != "" {
				c = id
			}
			enc := json.NewEncoder(e.out)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{"ip": ip, "crawler": c, "dns": o.dns, "snapshot": redmeshield.CrawlerSnapshot, "source": s.Stats().Crawlers.Source})
		case id != "":
			e.say("%s: known crawler %q", printable(ip, 64), id)
		case o.dns:
			e.say("%s: not a known crawler (published ranges and reverse DNS)", printable(ip, 64))
		default:
			e.say("%s: not a known crawler (published ranges; add --dns to also try reverse DNS)", printable(ip, 64))
		}
		if id != "" {
			return 0
		}
		return 1
	}
	fmt.Fprintln(e.errw, "Usage: redme-shield crawlers [list | check <ip> [--dns]]   (ranges update: npx redme-shield crawlers update, or python -m redme_shield crawlers update)")
	return 2
}

func run(e *env, args []string, cwd string) (int, error) {
	o := parseArgs(args)
	// Help and version answer first, whatever else was typed. Everything that is not a command of this tool is refused
	// here, before a file is written or a connection is made.
	if o.version && !o.help {
		e.say("%s", version)
		return 0, nil
	}
	if why := o.refusal(); why != "" && !o.help {
		fmt.Fprintf(e.errw, "%s Run `%s --help`.\n", why, self)
		return 2, nil
	}
	if o.help || o.cmd == "" {
		return cmdHelp(e), nil
	}
	switch o.cmd {
	case "init":
		return cmdInit(e, o, cwd)
	case "status":
		return cmdStatus(e, cwd), nil
	case "doctor", "selfcheck":
		return cmdDoctor(e, o, cwd), nil
	case "selftest":
		return cmdSelftest(e), nil
	case "crawlers":
		return cmdCrawlers(e, o), nil
	case "canary":
		return cmdCanary(e, o, cwd), nil
	}
	fmt.Fprintf(e.errw, "Unknown command: %s. Run `%s --help`.\n", printable(o.cmd, 40), self)
	return 2, nil
}

var canaryKinds = map[string]string{"key": "an API key", "bearer": "a bearer token", "session": "a session token", "reset": "a reset token"}

var canaryLabelRx = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,23}$`)

// cmdCanary prints a canary to plant in your own data (a made-up admin row, an unused entry of a secret store). It is
// derived from the installation seed and the label, so nothing is stored, written or sent: the engines of this
// installation recognise it because they hold the same seed. The value goes to standard output, the notes to standard
// error.
func cmdCanary(e *env, o options, cwd string) int {
	label, kind := "", o.kind
	if len(o.rest) == 1 {
		label = o.rest[0]
	}
	if kind == "" {
		kind = "key"
	}
	if !canaryLabelRx.MatchString(label) || canaryKinds[kind] == "" {
		fmt.Fprintln(e.errw, "Usage: redme-shield canary <label> [--kind key|bearer|session|reset] [--json]\n"+
			`  <label>: the name you will see when it comes back, 1 to 24 characters of a-z, 0-9, "_", "." and "-".`)
		return 2
	}
	settings, _, _ := readSettings(cwd)
	seed, secret, derived := settings["REDME_SHIELD_SEED"], setting{}, "REDME_SHIELD_SEED"
	seed.value = strings.TrimSpace(seed.value)
	if len(seed.value) < 16 {
		// Without a seed the engines derive their canary key from the pairing secret.
		seed, secret, derived = setting{}, settings["REDME_SHIELD_SECRET"], "REDME_SHIELD_SECRET"
		secret.value = strings.TrimSpace(secret.value)
	}
	if seed.value == "" && secret.value == "" {
		fmt.Fprintf(e.errw, "No REDME_SHIELD_SEED in the environment or in .env: without it an engine would not recognise the value after a restart.\nRun `%s init --offline` first (it writes the seed), or set REDME_SHIELD_SEED (32 or more random characters).\n", self)
		return 1
	}
	place := seed.from + secret.from
	if place == "environment" {
		place = "the environment"
	}
	value, err := redmeshield.NewWithOptions(redmeshield.Options{Seed: seed.value, Secret: secret.value, Logger: func(string, string) {}, KnownCrawlers: "off"}).PlantCanary(label, kind)
	if err != nil {
		fmt.Fprintln(e.errw, printable(err.Error(), 300))
		return 1
	}
	if o.json {
		js, _ := json.Marshal(struct {
			Label   string `json:"label"`
			Kind    string `json:"kind"`
			Value   string `json:"value"`
			Derived string `json:"derived_from"`
			Read    string `json:"read_from"`
		}{label, kind, value, derived, place})
		e.say("%s", js)
		return 0
	}
	e.say("%s", value)
	fmt.Fprintf(e.errw, "\nA canary to plant: %q (%s), derived from %s (%s). Nothing was stored or sent.\n", label, canaryKinds[kind], derived, place)
	fmt.Fprintln(e.errw, "  • Put it where no honest client reads a credential from: a made-up admin row, an unused entry of your secret store, a config value nothing uses.")
	fmt.Fprintln(e.errw, "  • Not where your sign-in could hand it to a real user: whoever sends it in a credential header is quarantined.")
	fmt.Fprintf(e.errw, "  • When it comes back you are told `planted:%s` (OnEvent, Stats().Recent, the log). The value itself is never logged or reported.\n", label)
	fmt.Fprintln(e.errw, "  • The engines must run with the same seed. A new seed makes every planted value an ordinary string: plant them again.")
	fmt.Fprintln(e.errw, "  • To check that the running application recognises it: send the value once in an Authorization header together with your QA token (REDME_SHIELD_TEST_TOKEN). The answer is 403 and nobody is blocked.")
	return 0
}

func main() {
	cwd, err := os.Getwd()
	if err != nil {
		cwd = "."
	}
	code, err := run(realEnv(), os.Args[1:], cwd)
	if err != nil {
		fmt.Fprintf(os.Stderr, "\n✗ %s\n", printable(err.Error(), 300))
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}
