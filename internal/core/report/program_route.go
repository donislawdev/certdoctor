package report

import "fmt"

// Route is which way a program goes to the target. The list is closed.
type Route string

const (
	// RouteProxy - the program asks a proxy for the target.
	RouteProxy Route = "proxy"
	// RouteDirect - the program connects to the server itself.
	RouteDirect Route = "direct"
	// RouteUndetermined - this run could not tell, and Detail says why.
	RouteUndetermined Route = "undetermined"
)

// AllRoutes lists every route exactly once, in declaration order.
var AllRoutes = []Route{RouteProxy, RouteDirect, RouteUndetermined}

// Valid reports whether r is one of the three.
func (r Route) Valid() bool {
	for _, known := range AllRoutes {
		if r == known {
			return true
		}
	}
	return false
}

// String makes Route printable without a conversion at every call site.
func (r Route) String() string { return string(r) }

// RouteDecider is what settled the route. The list is closed, and a route that
// was not established has none.
type RouteDecider string

const (
	// DecidedByOwnSettings - a setting of the program itself, which Setting and
	// SettingFile name.
	DecidedByOwnSettings RouteDecider = "own_settings"
	// DecidedByEnvironment - a variable, which Setting names.
	DecidedByEnvironment RouteDecider = "environment"
	// DecidedBySystemSettings - the proxy settings of this account, in Windows or
	// macOS.
	DecidedBySystemSettings RouteDecider = "system_settings"
	// DecidedByScript - the automatic configuration script those settings lead to.
	DecidedByScript RouteDecider = "configuration_script"
	// DecidedByNothing - no place the program looks in names a proxy for this
	// target, so it connects to the server itself.
	DecidedByNothing RouteDecider = "nothing"
)

// AllRouteDeciders lists every decider exactly once, in declaration order.
var AllRouteDeciders = []RouteDecider{
	DecidedByOwnSettings, DecidedByEnvironment, DecidedBySystemSettings, DecidedByScript, DecidedByNothing,
}

// Valid reports whether d is one of the five.
func (d RouteDecider) Valid() bool {
	for _, known := range AllRouteDeciders {
		if d == known {
			return true
		}
	}
	return false
}

// String makes RouteDecider printable without a conversion at every call site.
func (d RouteDecider) String() string { return string(d) }

// PassedProxy is a proxy this machine names for the target and a program does
// not use.
type PassedProxy struct {
	// NamedBy is the place that names it: the variables, the settings of this
	// account or the script they lead to.
	NamedBy RouteDecider
	// Variable is the variable that names it, and empty for the other places.
	Variable string
	// Server is the proxy itself.
	Server ProxyServer
}

// ProgramRoute is the body of a program's row in the proxy layer: whether that
// program goes to this target through a proxy, and what decides it - ADR191.
//
// THE UNIT IS THE PROGRAM, WHERE ProxyStack's IS THE PLACE. A place says what
// is written there, and two programs on one machine read different places - so
// "a proxy is set on this machine" is true while git goes past it. This row is
// the answer a person came for, and the rows of the places are its evidence.
//
// ONE ROW FOR EACH PROGRAM, FOR THE FILE A TYPED COMMAND STARTS. A second git
// further down PATH is not what "git clone" runs.
type ProgramRoute struct {
	// Program is the name the trust matrix gives the same program.
	Program string
	// Path is the file on PATH a typed command starts.
	Path string
	// Route is which way it goes, and DecidedBy what settled that.
	Route     Route
	DecidedBy RouteDecider
	// Setting is the setting or the variable that decided, and SettingFile the
	// file a setting is in. Both are empty where neither exists.
	Setting     string
	SettingFile string
	// Proxy is the proxy it goes through, and nil on any other route.
	Proxy *ProxyServer
	// GoesPast is the proxy this machine names for the target while the program
	// connects to the server itself. It is nil when there is no such proxy, and
	// when somebody told the program to leave this target out of it.
	GoesPast *PassedProxy
	// Detail is why the route was not established. It is set exactly when the
	// route is RouteUndetermined.
	Detail string
	// Caveats are this program's own sentences about the row: what to do where
	// no command is offered, and why none is.
	Caveats []string
	// Fix is the command that sends this program through the proxy it goes past.
	Fix *Fix
}

// breach refuses the states that would send a reader after the wrong setting.
func (r *ProgramRoute) breach() string {
	switch {
	case r.Program == "":
		return "says which way a program goes without naming the program"
	case r.Path == "":
		return fmt.Sprintf("says which way %s goes and names no file that starts it", r.Program)
	case !r.Route.Valid():
		return fmt.Sprintf("carries the route %q, which is outside the registry", r.Route)
	case r.Route == RouteUndetermined:
		return r.undeterminedBreach()
	}
	if broken := r.settledBreach(); broken != "" {
		return broken
	}
	return r.pastBreach()
}

// undeterminedBreach refuses a route nobody established that says anything a
// reader could take for an answer.
func (r *ProgramRoute) undeterminedBreach() string {
	if r.Detail == "" {
		return fmt.Sprintf("could not tell which way %s goes and does not say why", r.Program)
	}
	if r.DecidedBy != "" || r.Setting != "" || r.SettingFile != "" || r.Proxy != nil || r.GoesPast != nil || r.Fix != nil {
		return fmt.Sprintf("could not tell which way %s goes and reports what decided it", r.Program)
	}
	return ""
}

// settledBreach refuses an answer whose parts contradict each other.
func (r *ProgramRoute) settledBreach() string {
	named := r.DecidedBy == DecidedByOwnSettings || r.DecidedBy == DecidedByEnvironment
	switch {
	case r.Detail != "":
		return fmt.Sprintf("says which way %s goes and why that could not be told", r.Program)
	case !r.DecidedBy.Valid():
		return fmt.Sprintf("carries the decider %q, which is outside the registry", r.DecidedBy)
	case r.Setting == "" && (named || r.SettingFile != ""):
		return fmt.Sprintf("says a setting decides which way %s goes and does not name it", r.Program)
	case r.Route == RouteProxy && (r.Proxy == nil || r.Proxy.Address == ""):
		return fmt.Sprintf("sends %s through a proxy it does not name", r.Program)
	case r.Route == RouteProxy && r.DecidedBy == DecidedByNothing:
		return fmt.Sprintf("sends %s through a proxy that nothing decided on", r.Program)
	case r.Route == RouteDirect && r.Proxy != nil:
		return fmt.Sprintf("sends %s straight to the server and names a proxy it goes through", r.Program)
	}
	return ""
}

// pastBreach refuses a proxy gone past, or a command to use it, on a program
// that is not going past one.
func (r *ProgramRoute) pastBreach() string {
	past := r.GoesPast
	switch {
	case past == nil && r.Fix != nil:
		return fmt.Sprintf("offers a command to send %s through a proxy it is not going past", r.Program)
	case past == nil:
		return ""
	case r.Route != RouteDirect:
		return fmt.Sprintf("says %s goes past a proxy and through one", r.Program)
	case past.Server.Address == "":
		return fmt.Sprintf("says %s goes past a proxy and does not name it", r.Program)
	case past.NamedBy == DecidedByOwnSettings || past.NamedBy == DecidedByNothing || !past.NamedBy.Valid():
		return fmt.Sprintf("says %s goes past a proxy named by %q, which is no place a machine names one in",
			r.Program, past.NamedBy)
	case (past.NamedBy == DecidedByEnvironment) != (past.Variable != ""):
		return fmt.Sprintf("says %s goes past a proxy a variable names without naming the variable, or names one "+
			"for a proxy another place names", r.Program)
	case r.Fix != nil:
		return r.Fix.breach()
	}
	return ""
}
