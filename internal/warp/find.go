package warp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"
)

// ErrNotFound means that no endpoint and profile passed the check.
var ErrNotFound = errors.New("ни один эндпоинт/профиль не прошёл проверку (возможно, WARP блокируется полностью)")

// ErrOnlySlow means that endpoints answer, but none within the RTT limit.
var ErrOnlySlow = errors.New("замены быстрее нет: у всех найденных адресов RTT выше порога; если такая задержка устраивает, поднимите порог RTT в настройках")

const (
	maxGood      = 8  // endpoints remembered with a tunnel
	maxAnswering = 10 // endpoints that only answered the handshake, within a search
	maxShown     = 30 // results reported to the panel
)

// Finder looks for a working WARP connection. Its two dependencies are the
// network: tests replace them.
//
// It keeps the accounts it registered but found no use for and offers them to
// the next search. Otherwise a blocked WARP would mean a new Cloudflare
// account every ten minutes, for nothing.
type Finder struct {
	Scan     func(context.Context, Identity, []Candidate, ScanOptions) []Result
	Register func(context.Context, APIOptions, func(string, ...any)) (*Account, error)

	mu    sync.Mutex
	spare []*Account
}

// NewFinder returns a Finder that uses the real network.
func NewFinder() *Finder { return &Finder{Scan: Scan, Register: RegisterAuto} }

// spareLife is how long an unused account is offered again. After that a new
// one is worth a try: the old one itself may be the problem.
const spareLife = 24 * time.Hour

// takeAccount returns a spare account or registers one. An account is only
// ever handed to one search: two tunnels cannot share it.
func (f *Finder) takeAccount(ctx context.Context, s *Search) (acc *Account, fresh bool, err error) {
	f.mu.Lock()
	for len(f.spare) > 0 {
		acc := f.spare[0]
		f.spare = f.spare[1:]
		if time.Since(acc.Created) < spareLife {
			f.mu.Unlock()
			s.Logf("используется аккаунт WARP %s, зарегистрированный раньше", acc.ID)
			return acc, false, nil
		}
	}
	f.mu.Unlock()
	acc, err = f.Register(ctx, s.API, s.Logf)
	if err == nil {
		s.Logf("зарегистрирован аккаунт WARP %s", acc.ID)
	}
	return acc, true, err
}

func (f *Finder) keepAccount(acc *Account) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.spare = append(f.spare, acc)
}

// Search says where to start looking and how far to go. New tunnels and
// self-healing differ only in these starting conditions.
type Search struct {
	Account *Account // nil: register one first
	Recipe  Recipe   // tried first
	Current string   // the endpoint that has just failed with Recipe
	Good    []string // endpoints that worked before
	// NoSlow: do not settle for a connection over the RTT limit, because the
	// tunnel has a working one of that kind already.
	NoSlow bool

	Rotate     []string // profiles to try next
	Reregister bool     // as a last resort, try a new account
	API        APIOptions

	PerPool int         // hosts per pool in a full scan
	Ports   []int       // ports in a full scan
	Domains Domains     // sites for the QUIC disguise
	Options ScanOptions // Want and Progress are set by the search

	// Optional reports.
	Stage   func(stage string, p Progress)
	Results func([]Result) // the best of what was tested so far, without recipes
	Logf    func(format string, a ...any)
}

// Progress is how far a scan has got; zero before it begins.
type Progress struct {
	Done  int `json:"done"`
	Total int `json:"total"`
	Good  int `json:"good"`
}

func (p Progress) String() string {
	if p.Total == 0 {
		return ""
	}
	return fmt.Sprintf("%d/%d, рабочих %d", p.Done, p.Total, p.Good)
}

// Found is a connection that passed the check.
type Found struct {
	Result           // the endpoint and the exact recipe that was tested
	Account *Account // the account it was tested with
	Good    []string // endpoints worth trying next time, best first
	Why     string   // what had to change, for the log
}

// String is the connection in one line.
func (f *Found) String() string {
	mask := ""
	if f.Mask != "" {
		mask = ", маска " + f.Mask
	}
	return fmt.Sprintf("%s (профиль %s%s, RTT %.0f мс, потери %.0f%%)", f.Endpoint, f.Recipe.Profile, mask, f.RTT, f.Loss*100)
}

// Find tries, in this order: the given recipe on many endpoints, the other
// profiles, and a new account. It returns ErrNotFound when nothing works, and
// ErrOnlySlow when only slow connections do and s.NoSlow is set.
func (f *Finder) Find(ctx context.Context, s Search) (found *Found, err error) {
	if s.Stage == nil {
		s.Stage = func(string, Progress) {}
	}
	if s.Logf == nil {
		s.Logf = func(string, ...any) {}
	}
	run := &search{Finder: f, Search: s}
	var taken []*Account
	defer func() {
		for _, acc := range taken {
			if found == nil || acc != found.Account {
				f.keepAccount(acc)
			}
		}
	}()

	isNew := false // registered just now, so another one would not help
	if s.Account == nil {
		s.Stage("регистрация аккаунта WARP", Progress{})
		acc, fresh, err := f.takeAccount(ctx, &s)
		if err != nil {
			return nil, err
		}
		taken = append(taken, acc)
		run.Account, isNew = acc, fresh
	}

	// 1. the given recipe, new endpoint
	full := scope{perPool: s.PerPool, ports: s.Ports, want: 3}
	if got, err := run.try(ctx, s.Recipe, full, "поиск эндпоинта, профиль "+s.Recipe.Profile, "новый эндпоинт"); got != nil || err != nil {
		return got, err
	}

	// 2. other profiles, mostly on endpoints that already answered
	narrow := scope{perPool: 1, ports: PrimaryPorts, want: 2}
	for _, name := range RotationOrder(s.Recipe.Profile, s.Rotate) {
		r, err := s.Recipe.WithProfile(name, s.Domains)
		if err != nil {
			return nil, err
		}
		if got, err := run.try(ctx, r, narrow, "профиль "+name, "смена профиля на "+name); got != nil || err != nil {
			return got, err
		}
	}

	// 3. another account
	if isNew || !s.Reregister {
		return nil, ErrNotFound
	}
	s.Stage("перерегистрация WARP", Progress{})
	acc, _, err := f.takeAccount(ctx, &s)
	if err != nil {
		return nil, fmt.Errorf("перерегистрация: %w", err)
	}
	taken = append(taken, acc)
	run.Account = acc
	r := s.Recipe
	if r.Profile == ProfileImported || IsLegacy(r.Profile) {
		if r, err = r.WithProfile(DefaultProfile, s.Domains); err != nil {
			return nil, err
		}
	}
	if got, err := run.try(ctx, r, full, "новый аккаунт", "новый аккаунт WARP"); got != nil || err != nil {
		return got, err
	}
	return nil, ErrNotFound
}

// scope is how wide one scan goes.
type scope struct {
	perPool int
	ports   []int
	want    int // stop after this many good results
}

// search is the state of one Find.
type search struct {
	*Finder
	Search
	scans     int
	answering []string // completed a handshake but passed no traffic
	shown     []Result
}

// try scans endpoints with every disguise of a recipe. nil, nil means that
// nothing worked and the search goes on.
func (s *search) try(ctx context.Context, r Recipe, sc scope, stage, why string) (*Found, error) {
	vs := r.variants(s.Domains)
	for _, v := range vs {
		label := stage
		if len(vs) > 1 {
			if m, _, ok := maskOf(v.Params["i1"]); ok {
				label += " (" + m.Name + ")"
			}
		}
		s.Stage(label, Progress{})
		o := s.Options
		o.Want = sc.want
		o.Progress = func(done, total, good int) {
			s.Stage(label, Progress{done, total, good})
		}
		// the failed endpoint is skipped only with the recipe it failed with
		failed := ""
		if s.scans == 0 {
			failed = s.Current
		}
		res := s.Scan(ctx, s.Account.Identity(), v.Candidates(s.endpoints(sc, failed), s.Domains), o)
		s.scans++
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s.report(res)
		if len(res) > 0 && res[0].OK && res[0].Slow && s.NoSlow {
			return nil, ErrOnlySlow // a disguise or an account does not make the way shorter
		}
		if len(res) > 0 && res[0].OK {
			return &Found{Result: res[0], Account: s.Account, Good: goodList(res, s.Good), Why: why}, nil
		}
		for _, x := range res {
			if x.Handshake > 0 && len(s.answering) < maxAnswering && !slices.Contains(s.answering, x.Endpoint) {
				s.answering = append(s.answering, x.Endpoint)
			}
		}
	}
	return nil, nil
}

// endpoints lists what to scan: promising endpoints first, then random ones.
func (s *search) endpoints(sc scope, failed string) []string {
	seen := map[string]bool{"": true, failed: true}
	var out []string
	for _, list := range [][]string{s.answering, s.Good, {s.Current}, RandomEndpoints(sc.perPool, sc.ports)} {
		for _, ep := range list {
			if !seen[ep] {
				seen[ep] = true
				out = append(out, ep)
			}
		}
	}
	return out
}

func (s *search) report(res []Result) {
	if s.Results == nil {
		return
	}
	for _, r := range res {
		r.Recipe = Recipe{} // large, and thousands of them add up
		s.shown = append(s.shown, r)
	}
	sort.SliceStable(s.shown, func(i, j int) bool { return Better(s.shown[i], s.shown[j]) })
	s.shown = s.shown[:min(len(s.shown), maxShown)]
	s.Results(slices.Clone(s.shown))
}

// goodList puts the endpoints that have just worked before the older ones.
func goodList(res []Result, prev []string) []string {
	var out []string
	for _, r := range res {
		if r.OK && !slices.Contains(out, r.Endpoint) {
			out = append(out, r.Endpoint)
		}
	}
	for _, e := range prev {
		if !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out[:min(len(out), maxGood)]
}
