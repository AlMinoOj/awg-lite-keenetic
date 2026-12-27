package warp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
)

// ErrNotFound means that no endpoint and profile passed the check.
var ErrNotFound = errors.New("ни один эндпоинт/профиль не прошёл проверку (возможно, WARP блокируется полностью)")

const (
	maxGood      = 8  // endpoints remembered with a tunnel
	maxAnswering = 10 // endpoints that only answered the handshake, within a search
	maxShown     = 30 // results reported to the panel
)

// Finder looks for a working WARP connection. Its two dependencies are the
// network: tests replace them.
type Finder struct {
	Scan     func(context.Context, Identity, []Candidate, ScanOptions) []Result
	Register func(context.Context, APIOptions, func(string, ...any)) (*Account, error)
}

// NewFinder returns a Finder that uses the real network.
func NewFinder() Finder { return Finder{Scan: Scan, Register: RegisterAuto} }

// Search says where to start looking and how far to go. New tunnels and
// self-healing differ only in these starting conditions.
type Search struct {
	Account *Account // nil: register one first
	Recipe  Recipe   // tried first
	Current string   // the endpoint that has just failed with Recipe
	Good    []string // endpoints that worked before

	Rotate     []string // profiles to try next
	Reregister bool     // as a last resort, try a new account
	API        APIOptions

	PerPool int         // hosts per pool in a full scan
	Ports   []int       // ports in a full scan
	Domains Domains     // sites for the QUIC disguise
	Options ScanOptions // Want and Progress are set by the search

	// Optional reports.
	Stage   func(stage, progress string)
	Results func([]Result) // the best of what was tested so far, without recipes
	Logf    func(format string, a ...any)
}

// Found is a connection that passed the check.
type Found struct {
	Result           // the endpoint and the exact recipe that was tested
	Account *Account // the account it was tested with
	Good    []string // endpoints worth trying next time, best first
	Why     string   // what had to change, for the log
}

// Find tries, in this order: the given recipe on many endpoints, the other
// profiles, and a new account. It returns ErrNotFound when nothing works.
func (f Finder) Find(ctx context.Context, s Search) (*Found, error) {
	if s.Stage == nil {
		s.Stage = func(string, string) {}
	}
	if s.Logf == nil {
		s.Logf = func(string, ...any) {}
	}
	run := &search{Finder: f, Search: s}

	isNew := s.Account == nil
	if isNew {
		s.Stage("регистрация аккаунта WARP", "")
		acc, err := f.Register(ctx, s.API, s.Logf)
		if err != nil {
			return nil, err
		}
		s.Logf("зарегистрирован аккаунт WARP %s", acc.ID)
		run.Account = acc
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

	// 3. a new account; pointless if the one in use is new already
	if isNew || !s.Reregister {
		return nil, ErrNotFound
	}
	s.Stage("перерегистрация WARP", "")
	acc, err := f.Register(ctx, s.API, s.Logf)
	if err != nil {
		return nil, fmt.Errorf("перерегистрация: %w", err)
	}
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
	Finder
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
			label += map[bool]string{true: " (WebRTC)", false: " (QUIC)"}[MaskKind(v.Params["i1"]) == MaskWebRTC]
		}
		s.Stage(label, "")
		o := s.Options
		o.Want = sc.want
		o.Progress = func(done, total, good int) {
			s.Stage(label, fmt.Sprintf("%d/%d, рабочих %d", done, total, good))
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
