package taint

import (
	"bytes"
	"encoding/gob"
	"reflect"
	"testing"
)

func TestFuncSummaryGobRoundTrip(t *testing.T) {
	sum := &FuncSummary{
		nParams: 3,
		results: []ResultSummary{
			{Local: SinkSQL, Params: []Sink{0, SinkPath | SinkCommand, 0}},
			{Params: []Sink{SinkXSS, 0, SinkLog}},
		},
		mutations: []ResultSummary{
			{Params: []Sink{0, 0, SinkSSRF}},
			{Local: SinkRedirect, Params: []Sink{SinkRedirect, SinkCORS, 0}},
		},
	}

	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(sum); err != nil {
		t.Fatalf("encode: %v", err)
	}
	var got FuncSummary
	if err := gob.NewDecoder(&buf).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !summaryEqual(sum, &got) {
		t.Fatalf("round trip mismatch:\n got: %#v\nwant: %#v", got, *sum)
	}
	if !reflect.DeepEqual(len(got.results), len(sum.results)) ||
		!reflect.DeepEqual(len(got.mutations), len(sum.mutations)) {
		t.Fatalf("round trip changed summary lengths: %#v", got)
	}
	for i := range sum.results {
		if !reflect.DeepEqual(got.results[i].Params, sum.results[i].Params) {
			t.Fatalf("result %d params changed: got %v want %v", i, got.results[i].Params, sum.results[i].Params)
		}
	}
	for i := range sum.mutations {
		if !reflect.DeepEqual(got.mutations[i].Params, sum.mutations[i].Params) {
			t.Fatalf("mutation %d params changed: got %v want %v", i, got.mutations[i].Params, sum.mutations[i].Params)
		}
	}

	first, err := sum.GobEncode()
	if err != nil {
		t.Fatalf("GobEncode: %v", err)
	}
	second, err := sum.GobEncode()
	if err != nil {
		t.Fatalf("GobEncode second call: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("GobEncode is not deterministic")
	}
}

func TestFuncSummaryGobDecodeErrors(t *testing.T) {
	valid := &FuncSummary{
		nParams:   1,
		results:   []ResultSummary{{Local: SinkSQL}},
		mutations: []ResultSummary{{Params: []Sink{SinkPath}}},
	}
	data, err := valid.GobEncode()
	if err != nil {
		t.Fatal(err)
	}

	cases := map[string][]byte{
		"empty":                    nil,
		"truncated":                data[:len(data)-1],
		"trailing":                 append(append([]byte(nil), data...), 0),
		"bad varint":               {0x80},
		"huge results":             {1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
		"truncated result summary": {1, 1},
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			var got FuncSummary
			if err := got.GobDecode(input); err == nil {
				t.Fatalf("GobDecode(%x) succeeded: %#v", input, got)
			}
		})
	}
}

func TestSummaryHasFlow(t *testing.T) {
	if summaryHasFlow(nil) {
		t.Fatal("nil summary reported flow")
	}
	if summaryHasFlow(newFuncSummary(2, 3)) {
		t.Fatal("empty summary reported flow")
	}
	cases := []*FuncSummary{
		{nParams: 1, results: []ResultSummary{{Local: SinkPath}}},
		{nParams: 1, results: []ResultSummary{{Params: []Sink{0, SinkXSS}}}},
		{nParams: 2, mutations: []ResultSummary{{Local: SinkLog}}},
		{nParams: 2, mutations: []ResultSummary{{Params: []Sink{0, SinkCORS}}}},
	}
	for i, sum := range cases {
		if !summaryHasFlow(sum) {
			t.Fatalf("case %d: summary with flow not detected", i)
		}
	}
}
