package account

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
		a := Account{read: func() (Variables, error) { return Of(c.now), nil }, then: Of(c.then)}
		got, old := a.Environment(c.own)
		if !slices.Equal(got, c.want) || old != c.old {
			t.Errorf("%s: %q, an old value %v, want %q and %v", c.label, got, old, c.want, c.old)
		}
	}
}

// TestARunForAnAssistantIsGivenEveryVariableOfTheAccount - an app hands its
// server a few variables, and a report made with those alone would say that the
// rest are not set.
func TestARunForAnAssistantIsGivenEveryVariableOfTheAccount(t *testing.T) {
	for _, c := range []struct {
		label          string
		own, then, now []string
		want           []string
		old            bool
	}{
		{"what the app left out", []string{"A=1"}, []string{"CA=x", "A=1"}, []string{"CA=x", "A=1"}, []string{"A=1", "CA=x"}, false},
		{"what it left out, changed since", []string{"A=1"}, []string{"CA=old"}, []string{"CA=new"}, []string{"A=1", "CA=new"}, false},
		{"what it left out, set since", []string{"A=1"}, nil, []string{"CA=new"}, []string{"A=1", "CA=new"}, false},
		{"what it left out, deleted since", []string{"A=1"}, []string{"CA=old"}, nil, []string{"A=1"}, false},
		{"a value of its own", []string{"ca=mine"}, []string{"CA=x"}, []string{"CA=x"}, []string{"ca=mine"}, false},
		{"a value of its own, and the account's changed", []string{"CA=mine"}, []string{"CA=x"}, []string{"CA=y"}, []string{"CA=mine"}, true},
		{"folders it left out", []string{"PATH=T;S"}, []string{"Path=S;U"}, []string{"Path=S;U"}, []string{"Path=T;S;U"}, false},
		{"nothing kept for an account", []string{"A=1"}, nil, nil, []string{"A=1"}, false},
	} {
		a := Account{read: func() (Variables, error) { return Of(c.now), nil }, then: Of(c.then)}
		got, old := a.Whole(c.own)
		if !slices.Equal(got, c.want) || old != c.old {
			t.Errorf("%s: %q, an old value %v, want %q and %v", c.label, got, old, c.want, c.old)
		}
	}
	own := []string{"A=1"}
	unread := Open(func() (Variables, error) { return nil, errors.New("access is denied") })
	if got, old := unread.Whole(own); !slices.Equal(got, own) || !old {
		t.Errorf("an account that cannot be read: %q, an old value %v", got, old)
	}
}

// TestVariablesThatCannotBeReadLeaveTheWindowsOwn - at the start or before a
// run, and the run says it may have been given an old value either way.
func TestVariablesThatCannotBeReadLeaveTheWindowsOwn(t *testing.T) {
	own := []string{"A=1", ""}
	unread := errors.New("access is denied")
	for _, failing := range []int{0, 1} {
		times := 0
		a := Open(func() (Variables, error) {
			times++
			if times-1 == failing {
				return nil, unread
			}
			return Of([]string{"A=2"}), nil
		})
		if got, old := a.Environment(own); !slices.Equal(got, own) || !old {
			t.Errorf("reading number %d failed: %q, an old value %v", failing, got, old)
		}
	}
	if _, err := Read(); err != nil {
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

// TestARunIsGivenTheVariablesAskedFor puts each in the place of the account's
// own, or takes it away, by the rule this system reads names with.
func TestARunIsGivenTheVariablesAskedFor(t *testing.T) {
	own := []string{"PATH=x", "Https_Proxy=a", "HTTPS_PROXY=b", `=C:=C:\`}
	for _, c := range []struct {
		set     map[string]string
		anyCase bool
		want    []string
	}{
		{nil, true, own},
		{map[string]string{"HTTPS_PROXY": "n", "A": "1"}, true, []string{"PATH=x", `=C:=C:\`, "A=1", "HTTPS_PROXY=n"}},
		{map[string]string{"HTTPS_PROXY": "n"}, false, []string{"PATH=x", "Https_Proxy=a", `=C:=C:\`, "HTTPS_PROXY=n"}},
		{map[string]string{"HTTPS_PROXY": "", "B": ""}, false, []string{"PATH=x", "Https_Proxy=a", `=C:=C:\`}},
	} {
		if got := Set(own, c.set, c.anyCase); !slices.Equal(got, c.want) {
			t.Errorf("with %v in any spelling %v the run gets %q, want %q", c.set, c.anyCase, got, c.want)
		}
	}
	if own[1] != "Https_Proxy=a" {
		t.Error("the variables of this program were changed")
	}
}
