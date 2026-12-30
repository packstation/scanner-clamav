package main

import (
	"bytes"
	"testing"
)

func TestReloads(t *testing.T) {
	var to bytes.Buffer
	o, err := newOutput(&to)
	if err != nil {
		t.Fatal(err)
	}
	other, reload := "SelfCheck: Database status OK.\n", "Database correctly reloaded (355174 signatures)\n"
	want := ""
	for i := range int64(1000) {
		if _, err := o.in.WriteString(other + reload[:20]); err != nil {
			t.Fatal(err)
		}
		if n := o.reloads(); n != i {
			t.Fatalf("%d instead of %d in the middle of a line", n, i)
		}
		if _, err := o.in.WriteString(reload[20:]); err != nil {
			t.Fatal(err)
		}
		if n := o.reloads(); n != i+1 { // at once
			t.Fatalf("%d instead of %d after the line", n, i+1)
		}
		want += other + reload
	}
	if to.String() != want {
		t.Error("the output is not the same")
	}
}
