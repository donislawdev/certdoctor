package main

import (
	"errors"
	"slices"
	"testing"
)

// TestARunIsGivenWhatTheAccountsVariablesBecame is every way a variable can
// have changed since the window opened, against the window's own value of it.
func TestARunIsGivenWhatTheAccountsVariablesBecame(t *testing.T) {
	const drive = `=C:=C:\work`
	for _, c := range []struct {
		label          string
		own, then, now []string
		want           []string
		old            bool
	}{
		{"nothing changed", []string{"A=1", drive}, []string{"A=1", "B=2"}, []string{"A=1", "B=2"}, []string{"A=1", drive}, false},
		{"set after the window opened", []string{"A=1", drive}, []string{"A=1"}, []string{"A=1", "NODE_USE_SYSTEM_CA=1"},
			[]string{"A=1", drive, "NODE_USE_SYSTEM_CA=1"}, false},
		{"another value, by another spelling of the name", []string{"Ca=old", "A=1"}, []string{"CA=old"}, []string{"CA=new=er"},
			[]string{"A=1", "CA=new=er"}, false},
		{"deleted", []string{"CA=old", "A=1"}, []string{"CA=old"}, nil, []string{"A=1"}, false},
		{"set by what started the window, and changed since", []string{"CA=mine"}, []string{"CA=old"}, []string{"CA=new"}, []string{"CA=mine"}, true},
		{"set by what started the window, and new to the account", []string{"CA=mine"}, nil, []string{"CA=new"}, []string{"CA=mine"}, true},
		{"taken away by what started the window", []string{"A=1"}, []string{"CA=old"}, []string{"CA=new"}, []string{"A=1"}, true},
		{"already what the account has now", []string{"CA=new"}, []string{"CA=old"}, []string{"CA=new"}, []string{"CA=new"}, false},
		{"a folder more in the search path", []string{"Path=T;S;U"}, []string{"PATH=S;U"}, []string{"PATH=S;N;U"}, []string{"PATH=T;S;N;U"}, false},
		{"the search path gone", []string{"Path=T;S"}, []string{"Path=S"}, nil, []string{"Path=T"}, false},
	} {
		a := account{read: func() (variables, error) { return variablesOf(c.now), nil }, then: variablesOf(c.then)}
		got, old := a.environment(c.own)
		if !slices.Equal(got, c.want) || old != c.old {
			t.Errorf("%s: %q, an old value %v, want %q and %v", c.label, got, old, c.want, c.old)
		}
	}
}

// TestVariablesThatCannotBeReadLeaveTheWindowsOwn - at the start or before a
// run, and the run says it may have been given an old value either way.
func TestVariablesThatCannotBeReadLeaveTheWindowsOwn(t *testing.T) {
	own := []string{"A=1", ""}
	unread := errors.New("access is denied")
	for _, failing := range []int{0, 1} {
		times := 0
		a := openAccount(func() (variables, error) {
			times++
			if times-1 == failing {
				return nil, unread
			}
			return variablesOf([]string{"A=2"}), nil
		})
		if got, old := a.environment(own); !slices.Equal(got, own) || !old {
			t.Errorf("reading number %d failed: %q, an old value %v", failing, got, old)
		}
	}
	if _, err := accountVariables(); err != nil {
		t.Errorf("this machine's own: %v", err)
	}
}

// TestAFolderGoesWhereTheAccountHasIt - first, behind the one before it, at the
// end when that one is not in the window's path, and never twice.
func TestAFolderGoesWhereTheAccountHasIt(t *testing.T) {
	for _, c := range []struct{ own, then, now, want string }{
		{"S;U", "S;U", "N;S;U", "N;S;U"},
		{"T;S;U", "S;U", "S;N;M;U", "T;S;N;M;U"},
		{"T;U", "S;U", "S;N;U", "T;U;N"},
		{"N;S", "S", "S;N", "N;S"},
		{"S;S;U", "S;U", "U", "U"},
		{"S;;U", "S;U;", "S;U;N;", "S;U;N"},
		{"", "", "N", "N"},
	} {
		if got := withFolders(c.own, c.then, c.now); got != c.want {
			t.Errorf("%q, from %q to %q: %q, want %q", c.own, c.then, c.now, got, c.want)
		}
	}
}
