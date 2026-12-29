package dns

import (
	"bytes"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"testing"

	"github.com/tinfoil-factory/netfoil/internal/lru"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

// A response that the policy denies (here: a loopback A record, as in a DNS
// rebinding attempt) must not be cached. Otherwise the denied answer keeps
// being served from the cache -- with the default MaxTTL, for as long as the
// upstream chose -- even after the upstream starts returning an allowed
// address, turning a transient bad answer into a persistent NXDOMAIN.
func TestDeniedResponseIsNotCached(t *testing.T) {
	allowSuffixes, err := buildSuffixesSearch([]string{".com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	emptySearch, err := buildDomainSearch(nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := &Policy{
		exactSearchAllow:  emptySearch,
		suffixSearchAllow: allowSuffixes,
		exactSearchBlock:  emptySearch,
		suffixSearchBlock: emptySearch,
		knownTLDs:         map[string]struct{}{"com": {}},
		denyIPv4:          []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		allowIPv4:         []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
	}

	question := Question{Name: "example.com.", Type: RecordTypeA, Class: ClassTypeIN}
	upstreamIPs := []net.IP{net.IPv4(127, 0, 0, 1), net.IPv4(93, 184, 216, 34)}
	upstreamCalls := 0
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		ip := upstreamIPs[min(upstreamCalls, len(upstreamIPs)-1)]
		upstreamCalls++

		request := &Request{Question: question, RequestorPayloadSize: ednsMaxPayloadSize}
		body, err := MarshalResponse(request, &Response{
			Flags: Flags{RCODE: ResponseCodeNoError},
			Answers: []Answer{{
				Name:  question.Name,
				Type:  RecordTypeA,
				Class: ClassTypeIN,
				TTL:   3600,
				IPv4:  ip.To4(),
			}},
		}, false)
		if err != nil {
			return nil, err
		}

		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/dns-message"}},
			Body:       io.NopCloser(bytes.NewReader(body)),
		}, nil
	})

	dohURL, err := url.Parse("https://dns.example.com/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	w := &worker{
		cache:  lru.NewCache[timedResponse](16),
		config: &Config{MaxTTL: math.MaxUint32},
		dohClient: &DoHClient{
			httpClient: &http.Client{Transport: transport},
			dohURL:     dohURL,
		},
		policy: policy,
	}

	rawRequest, err := MarshalRequest(1, Flags{RD: true}, question)
	if err != nil {
		t.Fatal(err)
	}
	task := &workerTask{
		rawRequest:     rawRequest,
		responseLength: len(rawRequest),
		connectionType: ConnectionTypeUDP,
		remote:         "127.0.0.1:12345",
	}

	// First answer is a denied loopback address.
	result, err := w.process(task)
	if err != nil {
		t.Fatal(err)
	}
	if result.allowed {
		t.Fatalf("loopback answer should be denied")
	}

	// The upstream now returns an allowed address. The denied answer must
	// not be replayed from the cache.
	result, err = w.process(task)
	if err != nil {
		t.Fatal(err)
	}
	if !result.allowed {
		t.Fatalf("allowed answer after a denied one should be allowed, got denied (cache hit: %t, upstream calls: %d)", result.cacheHit, upstreamCalls)
	}
	if upstreamCalls != 2 {
		t.Fatalf("expected the second query to go upstream, got %d upstream calls", upstreamCalls)
	}

	// The allowed answer is still cached as before.
	result, err = w.process(task)
	if err != nil {
		t.Fatal(err)
	}
	if !result.allowed || !result.cacheHit {
		t.Fatalf("expected a cache hit for the allowed answer, allowed: %t, cache hit: %t", result.allowed, result.cacheHit)
	}
	if upstreamCalls != 2 {
		t.Fatalf("expected no further upstream calls, got %d", upstreamCalls)
	}
}
