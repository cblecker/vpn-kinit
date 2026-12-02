// Command vpn-kinit watches for a VPN tunnel interface (NetBird's
// WireGuard interface) to come up and runs kinit when it does — and,
// while the tunnel stays up, again shortly before the ticket expires.
// On macOS, kinit acquires tickets using the password stored in the
// login Keychain, and vpn-kinit runs as a per-user LaunchAgent. See
// README.md.
//
// The platform-specific piece is the route monitor that hints when the
// routing table changes (route_darwin.go); everything in this file is
// portable.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// version is stamped at build time with -ldflags "-X main.version=...";
// plain `go build` leaves it at "dev".
var version = "dev"

// krb5ConfPath is where KDC discovery looks for the Kerberos
// configuration. A variable so tests can point it at a fixture.
var krb5ConfPath = "/etc/krb5.conf"

const (
	tickerInterval       = 60 * time.Second // backstop for missed route events (e.g. across sleep/wake)
	pendingRetryInterval = 5 * time.Second  // re-probe the KDC before a round's first kinit
	kinitTimeout         = 30 * time.Second
	probeTimeout         = 3 * time.Second
	klistTimeout         = 5 * time.Second
	notifyTimeout        = 5 * time.Second
	maxAttempts          = 10 // kinit attempts per up-transition
	kerberosPort         = "88"

	// klistTimestamp is the timestamp layout in `klist --json` output,
	// e.g. "20260810171651", taken as local time to match what plain
	// klist displays.
	klistTimestamp = "20060102150405"

	// fallbackLifetime stands in for the ticket lifetime when the
	// expiry can't be read after a successful kinit, so refreshes
	// degrade to a fixed period instead of firing on every tick.
	fallbackLifetime = 8 * time.Hour
)

// config is the parsed command line.
type config struct {
	iface     string
	kinit     string
	kdc       string
	cooldown  time.Duration
	refresh   time.Duration
	debug     bool
	kinitArgs []string // anything after "--", passed through to kinit
}

// errVersion is returned by parseFlags for -version, which prints the
// version and exits successfully rather than starting the daemon.
var errVersion = errors.New("version requested")

// errNoTicket is returned by ticketExpiry when klist ran and its output
// parsed, but the default credential cache holds no usable krbtgt.
var errNoTicket = errors.New("no ticket in the default credential cache")

// parseFlags parses args into a config. It writes its own diagnostics
// (bad flags, invalid values, usage) to out, the way flag.FlagSet does,
// so callers only need the error for the exit status. Every error but
// errVersion means the daemon should not start.
func parseFlags(name string, args []string, out io.Writer) (*config, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(out)

	var cfg config
	fs.StringVar(&cfg.iface, "interface", defaultInterface, "tunnel interface to watch")
	fs.StringVar(&cfg.kinit, "kinit", "/usr/bin/kinit", "path to kinit")
	fs.DurationVar(&cfg.cooldown, "cooldown", 30*time.Second, "minimum interval between kinit attempts")
	fs.DurationVar(&cfg.refresh, "refresh", time.Hour, "re-run kinit when the ticket has less than this left (0 disables refresh)")
	fs.StringVar(&cfg.kdc, "kdc", "", "KDC to probe for reachability as host[:port] (default: auto-discover from /etc/krb5.conf or DNS SRV)")
	fs.BoolVar(&cfg.debug, "debug", false, "enable debug logging")
	showVersion := fs.Bool("version", false, "print the version and exit")

	// Write errors are dropped throughout: usage goes to a stream we are
	// about to exit on, and there is nowhere left to report a failure to.
	// flag's own PrintDefaults does the same.
	fs.Usage = func() {
		_, _ = fmt.Fprintf(out, "Usage: %s [flags] [-- kinit args...]\n\n"+
			"Runs kinit when the VPN tunnel interface comes up, and again\n"+
			"shortly before the ticket expires while it stays up.\n\nFlags:\n", name)
		fs.PrintDefaults()
		_, _ = fmt.Fprintf(out, "\nArguments after -- are passed through to kinit, e.g.\n"+
			"  %s -- -kt /path/to/keytab user@REALM\n", name)
	}

	if err := fs.Parse(args); err != nil {
		return nil, err // flag has already reported it to out
	}
	if *showVersion {
		return nil, errVersion
	}
	// Negative durations parse fine but are meaningless here: a negative
	// refresh would never fire and a negative cooldown would disable the
	// rate limit, both silently.
	if cfg.refresh < 0 {
		return nil, flagErrorf(fs, out, "-refresh must be zero or positive, got %s", cfg.refresh)
	}
	if cfg.cooldown < 0 {
		return nil, flagErrorf(fs, out, "-cooldown must be zero or positive, got %s", cfg.cooldown)
	}
	cfg.kinitArgs = fs.Args()
	return &cfg, nil
}

// flagErrorf reports an invalid flag value the way flag.FlagSet reports a
// parse error: the message, then usage.
func flagErrorf(fs *flag.FlagSet, out io.Writer, format string, args ...any) error {
	err := fmt.Errorf(format, args...)
	_, _ = fmt.Fprintln(out, err)
	fs.Usage()
	return err
}

func main() {
	name := filepath.Base(os.Args[0])
	cfg, err := parseFlags(name, os.Args[1:], os.Stderr)
	switch {
	case errors.Is(err, errVersion):
		fmt.Println(name, version)
		return
	case errors.Is(err, flag.ErrHelp):
		return
	case err != nil:
		os.Exit(2)
	}

	level := slog.LevelInfo
	if cfg.debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	run(ctx, cfg, log)
}

// run drives the monitor until ctx is cancelled.
func run(ctx context.Context, cfg *config, log *slog.Logger) {
	m := &monitor{
		iface:     cfg.iface,
		kinit:     cfg.kinit,
		kinitArgs: cfg.kinitArgs,
		cooldown:  cfg.cooldown,
		refresh:   cfg.refresh,
		klist:     filepath.Join(filepath.Dir(cfg.kinit), "klist"),
		log:       log,
	}
	m.discoverKDC(cfg.kdc)

	events := make(chan struct{}, 1) // capacity 1: bursts coalesce
	go routeListen(ctx, events, log)

	log.Info("vpn-kinit started", "version", version, "interface", m.iface, "kinit", m.kinit)
	m.loop(ctx, events)
}

// monitor holds the edge-detection state machine. All fields are only
// accessed from the main goroutine.
type monitor struct {
	iface     string
	kinit     string
	kinitArgs []string
	cooldown  time.Duration
	refresh   time.Duration // re-kinit when the ticket has less than this left; 0 disables
	klist     string        // path to klist, for reading the ticket expiry
	kdc       string        // host:port to probe; empty means no probe possible (yet)
	realm     string        // for lazy DNS SRV discovery when kdc is empty
	log       *slog.Logger

	// ifaceUp reports whether iface is up. Nil, outside tests, means ask
	// the kernel: the interface is the one input with no path through the
	// fields above, and faking a tunnel coming and going is the only way
	// to drive the transitions in evaluate.
	ifaceUp func(string) bool

	// notify shows the user a desktop notification. Nil, outside tests,
	// means osascript; tests record the calls instead of posting them.
	notify func(ctx context.Context, title, message string) error

	wasUp       bool
	done        bool      // kinit succeeded for the current up-period
	attempts    int       // kinit attempts in the current up-period
	lastAttempt time.Time // persists across transitions: flap guard
	expiresAt   time.Time // TGT expiry as of the last klist read; zero = unknown

	// ticketLife caps the refresh margin. It is the true lifetime of
	// the last ticket seen: time-to-expiry measured at our own kinit,
	// or the Issued→Expires span of a ticket read from the cache —
	// never derived from anchors an out-of-band kinit could skew.
	ticketLife time.Duration
}

// discoverKDC resolves which KDC to probe before running kinit:
// explicit flag, then /etc/krb5.conf, then (lazily, at probe time)
// DNS SRV. With no KDC found kinit runs unguarded.
func (m *monitor) discoverKDC(flagVal string) {
	if flagVal != "" {
		m.kdc = withDefaultPort(flagVal)
		m.log.Info("probing KDC from flag", "kdc", m.kdc)
		return
	}
	realm, kdcs := parseKrb5Conf(krb5ConfPath)
	m.realm = realm
	if len(kdcs) > 0 {
		m.kdc = withDefaultPort(kdcs[0])
		m.log.Info("probing KDC from krb5.conf", "kdc", m.kdc, "realm", realm)
		return
	}
	if realm != "" {
		m.log.Info("no kdc entry in krb5.conf, will try DNS SRV", "realm", realm)
		return
	}
	m.log.Warn("no KDC discovered; kinit will run without a reachability probe")
}

// interfaceUp reports whether the named interface exists and is up. A
// missing interface is not an error here: NetBird's utun only exists
// while the tunnel does, so "no such interface" is the normal down state.
func interfaceUp(name string) bool {
	ifi, err := net.InterfaceByName(name)
	return err == nil && ifi.Flags&net.FlagUp != 0
}

// up reports whether the watched interface is up, through the ifaceUp
// seam when one is installed.
func (m *monitor) up() bool {
	if m.ifaceUp != nil {
		return m.ifaceUp(m.iface)
	}
	return interfaceUp(m.iface)
}

// evaluate runs the edge detection: it compares the interface's current
// state against the last one seen and acts on the transition. Every
// trigger source -- route event, ticker, pending retry, startup --
// funnels through here, so it must be cheap and idempotent when nothing
// has changed.
func (m *monitor) evaluate(ctx context.Context) {
	up := m.up()
	switch {
	case up && !m.wasUp:
		m.wasUp, m.done, m.attempts = true, false, 0
		m.log.Info("interface up", "interface", m.iface)
		if m.refresh > 0 && !m.ticketExpiring(ctx) {
			m.done = true // an existing ticket is still fresh: nothing to do until it nears expiry
			m.log.Info("existing ticket still valid, skipping kinit", "expires", m.expiresAt)
			return
		}
		m.tryKinit(ctx)
	case up && m.wasUp:
		switch {
		case !m.done:
			m.tryKinit(ctx)
		case m.refresh > 0 && m.ticketExpiring(ctx):
			m.log.Info("ticket expiring, refreshing", "expires", m.expiresAt)
			m.done, m.attempts = false, 0
			m.tryKinit(ctx)
		}
	case !up && m.wasUp:
		m.wasUp, m.done = false, false
		m.expiresAt = time.Time{} // may go stale while down: force a klist re-read on the next up
		m.log.Info("interface down", "interface", m.iface)
	}
}

// loop feeds every trigger source into evaluate until ctx is cancelled.
func (m *monitor) loop(ctx context.Context, events <-chan struct{}) {
	// Once the tunnel is up, route events dry up well before it carries
	// traffic, so the wait for the KDC gets its own short retry timer
	// rather than waiting up to a full tick. The interval runs from the
	// start of each check, so a slow probe doesn't stretch it.
	var retry <-chan time.Time
	check := func() {
		start := time.Now()
		m.evaluate(ctx)
		retry = nil
		if m.pending() {
			retry = time.After(pendingRetryInterval - time.Since(start))
		}
	}

	check() // interface may already be up at startup

	ticker := time.NewTicker(tickerInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			m.log.Info("shutting down")
			return
		case <-events:
			check()
		case <-ticker.C:
			check()
		case <-retry:
			check()
		}
	}
}

// pending reports whether the current round -- a reconnect, or a refresh
// as the ticket nears expiry -- is still waiting for the KDC before its
// first kinit attempt. Retries after a failed kinit stay on the ticker,
// so the attempt cap keeps its time window.
func (m *monitor) pending() bool {
	return m.wasUp && !m.done && m.attempts == 0
}

// tryKinit runs kinit if the guards allow it, and records what the
// resulting ticket is worth. The three guards are deliberately ordered:
// the attempt cap keeps a hopeless configuration from retrying forever,
// the cooldown keeps a flapping tunnel from running kinit per event, and
// the KDC probe costs neither -- a tunnel that is up but not yet routing
// is the normal case, not a failure to spend attempts on. A kinit that
// exits 0 but leaves no ticket in the default cache ends the up-period
// with a notification: nothing will find a ticket stored anywhere else,
// and retrying would only strand more of them.
func (m *monitor) tryKinit(ctx context.Context) {
	if m.attempts >= maxAttempts {
		return // gave up for this up-period; logged when the cap was hit
	}
	if time.Since(m.lastAttempt) < m.cooldown {
		return // rate-limited; a later trigger (ticker at worst) retries
	}
	if !m.kdcReachable() {
		return // probe failures are free: no attempt or cooldown consumed
	}
	m.attempts++
	m.lastAttempt = time.Now()

	cctx, cancel := context.WithTimeout(ctx, kinitTimeout)
	defer cancel()
	out, err := exec.CommandContext(cctx, m.kinit, m.kinitArgs...).CombinedOutput()
	if err != nil {
		m.log.Error("kinit failed", "attempt", m.attempts, "max", maxAttempts,
			"err", err, "output", strings.TrimSpace(string(out)))
		if m.attempts >= maxAttempts {
			m.log.Error("giving up until next reconnect", "interface", m.iface)
		}
		return
	}
	if m.refresh <= 0 {
		m.done = true
		m.log.Info("kinit succeeded", "attempt", m.attempts)
		return
	}
	exp, issued, err := m.ticketExpiry(ctx)
	if errors.Is(err, errNoTicket) {
		// klist read the default cache fine and it holds no TGT: the
		// ticket went somewhere nothing else will look. Retrying would
		// only strand more tickets in stray caches, so stop for this
		// up-period and tell the user, who has to clear the caches.
		m.attempts = maxAttempts
		m.log.Error("kinit succeeded but the default credential cache has no ticket; giving up until next reconnect",
			"interface", m.iface, "hint", "another cache may hold it; run kdestroy -A && kinit")
		m.alert(ctx, "Kerberos ticket missing",
			"kinit succeeded but the default cache has no ticket. Run: kdestroy -A && kinit")
		return
	}
	m.done = true
	switch {
	case err == nil && exp.After(time.Now()):
		m.expiresAt = exp
		m.ticketLife = time.Until(exp)
		m.log.Info("kinit succeeded", "attempt", m.attempts, "expires", exp)
		// A ticket acquired moments ago should read as issued about
		// now; a large gap means the klist timestamps are not in
		// local time and refresh timing will be off by that gap.
		if gap := time.Since(issued); !issued.IsZero() && (gap > time.Hour || gap < -time.Hour) {
			m.log.Warn("fresh ticket's issue time is far from now; klist timestamps may not be local time", "issued", issued)
		}
	case err == nil: // a fresh ticket reading as already expired: timestamps unusable
		m.expiresAt = time.Now().Add(fallbackLifetime)
		m.ticketLife = fallbackLifetime
		m.log.Warn("kinit succeeded but the fresh ticket reads as expired; assuming a lifetime",
			"read", exp, "assumed", fallbackLifetime)
	default:
		m.expiresAt = time.Now().Add(fallbackLifetime)
		m.ticketLife = fallbackLifetime
		m.log.Warn("kinit succeeded but the ticket expiry is unreadable; assuming a lifetime",
			"assumed", fallbackLifetime)
	}
}

// alert shows the user a desktop notification, for failures that need
// them to act. The log is the record; a notification that cannot be
// posted is only worth a warning there.
func (m *monitor) alert(ctx context.Context, title, message string) {
	ctx, cancel := context.WithTimeout(ctx, notifyTimeout)
	defer cancel()
	notify := m.notify
	if notify == nil {
		notify = osascriptNotify
	}
	if err := notify(ctx, title, message); err != nil {
		m.log.Warn("could not post notification", "err", err)
	}
}

// osascriptNotify posts a notification through AppleScript. The text is
// passed as arguments rather than spliced into the script, so nothing in
// it needs escaping.
func osascriptNotify(ctx context.Context, title, message string) error {
	out, err := exec.CommandContext(ctx, "/usr/bin/osascript",
		"-e", "on run argv",
		"-e", "display notification (item 2 of argv) with title (item 1 of argv)",
		"-e", "end run",
		title, message).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ticketExpiring reports whether the TGT is missing or within the
// refresh margin of expiry. The cached expiry keeps klist from running
// on every tick; it is re-read once the cached time nears, which also
// notices tickets acquired behind vpn-kinit's back (a manual kinit).
func (m *monitor) ticketExpiring(ctx context.Context) bool {
	if time.Until(m.expiresAt) > m.margin() {
		return false
	}
	exp, iss, err := m.ticketExpiry(ctx)
	if err != nil {
		return true // no readable ticket: treat as expired
	}
	m.expiresAt = exp
	if life := exp.Sub(iss); !iss.IsZero() && life > 0 {
		m.ticketLife = life // so the margin cap applies to tickets vpn-kinit didn't acquire
	}
	return time.Until(exp) <= m.margin()
}

// margin returns the effective refresh margin: -refresh, capped at half
// the last observed ticket lifetime so a margin misconfigured to exceed
// the lifetime cannot turn into a kinit-per-cooldown loop.
func (m *monitor) margin() time.Duration {
	if m.ticketLife > 0 && m.ticketLife/2 < m.refresh {
		return m.ticketLife / 2
	}
	return m.refresh
}

// ticketExpiry reads the TGT's expiry and issue time from
// `klist --json`. It prefers the ticket-granting ticket for the cache
// principal's own realm, falling back to the latest-expiring krbtgt.
// It returns errNoTicket when klist's output parses but holds no usable
// krbtgt, and klist's own error when it could not be run or parsed.
func (m *monitor) ticketExpiry(ctx context.Context) (expires, issued time.Time, err error) {
	cctx, cancel := context.WithTimeout(ctx, klistTimeout)
	defer cancel()
	out, err := exec.CommandContext(cctx, m.klist, "--json").Output()
	if err != nil {
		var stderr []byte
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			stderr = ee.Stderr
		}
		m.log.Debug("klist failed", "klist", m.klist, "err", err,
			"stderr", strings.TrimSpace(string(stderr)))
		return time.Time{}, time.Time{}, err
	}
	var cache struct {
		Principal string `json:"principal"`
		Tickets   []struct {
			Issued    string `json:"Issued"`
			Expires   string `json:"Expires"`
			Principal string `json:"Principal"`
		} `json:"tickets"`
	}
	if err := json.Unmarshal(out, &cache); err != nil {
		m.log.Debug("unparseable klist output", "err", err)
		return time.Time{}, time.Time{}, err
	}
	var tgt string
	if i := strings.LastIndex(cache.Principal, "@"); i >= 0 {
		realm := cache.Principal[i+1:]
		tgt = "krbtgt/" + realm + "@" + realm
	}
	var sawTGT bool
	for _, t := range cache.Tickets {
		if !strings.HasPrefix(t.Principal, "krbtgt/") {
			continue
		}
		sawTGT = true
		exp, err := time.ParseInLocation(klistTimestamp, t.Expires, time.Local)
		if err != nil {
			continue
		}
		// A failed parse yields the zero time, which disables the
		// optional issue-time uses (sanity warning, lifetime cap).
		iss, _ := time.ParseInLocation(klistTimestamp, t.Issued, time.Local)
		if t.Principal == tgt {
			return exp, iss, nil
		}
		if exp.After(expires) {
			expires, issued = exp, iss
		}
	}
	switch {
	case !expires.IsZero():
		return expires, issued, nil
	case sawTGT:
		// A TGT is there but its expiry is unreadable -- a klist format
		// change, not a missing ticket -- so the caller must not treat
		// it as errNoTicket.
		m.log.Debug("unparseable ticket expiry in klist output")
		return time.Time{}, time.Time{}, errors.New("unparseable TGT expiry in klist output")
	default:
		// Includes an empty default cache, which macOS klist reports as
		// `{ "version" : 1 }` with exit status 0.
		m.log.Debug("no ticket in the default credential cache", "cache_exists", cache.Principal != "")
		return time.Time{}, time.Time{}, errNoTicket
	}
}

// kdcReachable reports whether the KDC accepts TCP connections. When no
// KDC is known it tries DNS SRV discovery first (the realm's DNS may
// only resolve once the tunnel is up), and gates nothing if that fails.
func (m *monitor) kdcReachable() bool {
	if m.kdc == "" && m.realm != "" {
		if kdc := lookupKDCSRV(m.realm); kdc != "" {
			m.kdc = kdc
			m.log.Info("probing KDC from DNS SRV", "kdc", m.kdc, "realm", m.realm)
		}
	}
	if m.kdc == "" {
		return true
	}
	conn, err := net.DialTimeout("tcp", m.kdc, probeTimeout)
	if err != nil {
		m.log.Debug("KDC not reachable yet", "kdc", m.kdc, "err", err)
		return false
	}
	_ = conn.Close()
	return true
}

// lookupKDCSRV returns the first KDC advertised for the realm over DNS
// SRV, or empty if the lookup fails -- which it will until the tunnel
// carries the realm's DNS, hence the retry on every probe.
func lookupKDCSRV(realm string) string {
	_, addrs, err := net.LookupSRV("kerberos", "tcp", realm)
	if err != nil || len(addrs) == 0 {
		return ""
	}
	target := strings.TrimSuffix(addrs[0].Target, ".")
	return net.JoinHostPort(target, strconv.Itoa(int(addrs[0].Port)))
}

// withDefaultPort adds the Kerberos port to a bare host, leaving an
// address that already carries one alone.
func withDefaultPort(hostport string) string {
	if _, _, err := net.SplitHostPort(hostport); err == nil {
		return hostport
	}
	return net.JoinHostPort(hostport, kerberosPort)
}

// parseKrb5Conf extracts default_realm and that realm's kdc entries.
// It understands just enough of the krb5.conf format for this purpose:
// comments, [section] headers, key = value lines, and one level of
// braced realm blocks. Braces are read wherever they fall on a line, so
// both the conventional layout and a realm written entirely on one line
// parse. include/includedir directives are not followed.
func parseKrb5Conf(path string) (realm string, kdcs []string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", nil
	}
	var section, curRealm string
	realmKDCs := make(map[string][]string)
	for line := range strings.Lines(string(data)) {
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section, curRealm = strings.ToLower(line[1:len(line)-1]), ""
			continue
		}
		switch section {
		case "libdefaults":
			if key, value, ok := strings.Cut(line, "="); ok && strings.EqualFold(strings.TrimSpace(key), "default_realm") {
				realm = strings.TrimSpace(value)
			}
		case "realms":
			curRealm = parseRealmLine(line, curRealm, realmKDCs)
		}
	}
	return realm, realmKDCs[realm]
}

// parseRealmLine reads one line of the [realms] section, given the realm
// block currently open (empty for none), and returns the block still open
// after it. Opening and closing braces are found by position rather than
// by matching the whole line, so a block written as
//
//	EXAMPLE.COM = { kdc = kdc.example.com }
//
// yields the same kdc as the conventional multi-line spelling -- and a
// closing brace trailing the last entry does not end up inside its value.
func parseRealmLine(line, curRealm string, realmKDCs map[string][]string) string {
	for line != "" {
		if curRealm == "" {
			key, rest, ok := strings.Cut(line, "=")
			rest = strings.TrimSpace(rest)
			if !ok || !strings.HasPrefix(rest, "{") {
				return "" // not a realm block opener; nothing else on this line can be one
			}
			curRealm = strings.TrimSpace(key)
			line = strings.TrimSpace(rest[1:])
			continue
		}
		entry, rest, closed := strings.Cut(line, "}")
		if key, value, ok := strings.Cut(entry, "="); ok && strings.EqualFold(strings.TrimSpace(key), "kdc") {
			realmKDCs[curRealm] = append(realmKDCs[curRealm], strings.TrimSpace(value))
		}
		if !closed {
			return curRealm
		}
		// The block ended; anything after the brace starts a new one.
		curRealm, line = "", strings.TrimSpace(rest)
	}
	return curRealm
}
