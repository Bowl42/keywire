package observe

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

const goodParent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

func TestCheckTrace(t *testing.T) {
	many := make([]string, 32)
	for i := range many {
		many[i] = fmt.Sprintf("k%d=v", i)
	}
	ok := []TraceContext{
		{Parent: goodParent},
		{Parent: goodParent, State: "congo=t61rcWkgMzE"},
		{Parent: goodParent, State: "rojo=00f067aa0ba902b7, congo=t61rcWkgMzE"},
		{Parent: goodParent, State: "\tfoo@bar=1 ,a=b c"},
		{Parent: goodParent, State: strings.Join(many, ",")},
		{Parent: goodParent, State: "a=" + strings.Repeat("x", 256)},
	}
	for _, tc := range ok {
		if err := CheckTrace(tc); err != nil {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	bad := []TraceContext{
		{},
		{State: "a=b"},
		{Parent: strings.Replace(goodParent, "00-", "01-", 1)},
		{Parent: strings.Replace(goodParent, "4bf9", "4BF9", 1)},
		{Parent: "00-00000000000000000000000000000000-00f067aa0ba902b7-01"},
		{Parent: "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"},
		{Parent: goodParent + "0"},
		{Parent: goodParent[:54]},
		{Parent: strings.Replace(goodParent, "-01", "-0g", 1)},
		{Parent: goodParent, State: "a=b,a=c"},
		{Parent: goodParent, State: "A=b"},
		{Parent: goodParent, State: "a="},
		{Parent: goodParent, State: "a=b,"},
		{Parent: goodParent, State: "a=b=c"},
		{Parent: goodParent, State: "a=b " + "\x7f"},
		{Parent: goodParent, State: strings.Join(append(many, "x=y"), ",")},
		{Parent: goodParent, State: "a=" + strings.Repeat("x", 511)},
		{Parent: goodParent, State: "1a=b"},
		{Parent: goodParent, State: "a@b@c=d"},
		{Parent: goodParent, State: "a@0b=d"},
	}
	for _, tc := range bad {
		if err := CheckTrace(tc); !errors.Is(err, ErrTrace) {
			t.Errorf("%+v: got %v", tc, err)
		}
	}
}

type classed struct{ c Class }

func (e classed) Error() string { return "classed" }
func (e classed) Class() Class  { return e.c }

func TestClassOf(t *testing.T) {
	if c, ok := ClassOf(fmt.Errorf("wrap: %w", classed{ClassBusy})); !ok || c != ClassBusy {
		t.Fatal(c, ok)
	}
	if c, ok := ClassOf(classed{Class(200)}); !ok || c != ClassError {
		t.Fatal(c, ok)
	}
	if _, ok := ClassOf(errors.New("x")); ok {
		t.Fatal("plain error classed")
	}
	if Class(200).String() != "error" || ClassCanceled.String() != "canceled" {
		t.Fatal("names")
	}
}

func TestValues(t *testing.T) {
	if !Bool(true).AsBool() || Bool(false).AsBool() || Int(-3).AsInt() != -3 || String("x").AsString() != "x" {
		t.Fatal("values")
	}
	if a := MS("k", "v"); !a.Metric || a.Value.Kind() != KindString {
		t.Fatal(a)
	}
}
