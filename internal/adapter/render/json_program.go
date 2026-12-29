package render

import "github.com/donislawdev/certdoctor/internal/core/report"

// jsonProgramRoute is the eleventh body: ONE PROGRAM and which way it goes to
// this target.
type jsonProgramRoute struct {
	// The name the trust_store rows give the same program, and the file on PATH
	// a typed command starts.
	Program string `json:"program"`
	Path    string `json:"path"`
	// One of proxy, direct, undetermined.
	Route string `json:"route"`
	// One of own_settings, environment, system_settings, configuration_script,
	// nothing - and null when the route is undetermined.
	DecidedBy *string `json:"decided_by"`
	// The setting or the variable that decided, and the file a setting is in.
	// Null where there is none.
	Setting     *string `json:"setting"`
	SettingFile *string `json:"setting_file"`
	// Null on every route but proxy.
	Proxy *jsonProxyServer `json:"proxy"`
	// The proxy this machine names for the target while the program connects to
	// the server itself. Null when it goes past none.
	GoesPast *jsonPassedProxy `json:"goes_past"`
	// Why the route is undetermined, and null on every other.
	Detail *string `json:"detail"`
	// Never null. Our sentences about this program.
	Caveats []string `json:"caveats"`
	// The command that sends the program through the proxy it goes past, or null.
	Fix *jsonFix `json:"fix"`
}

// jsonPassedProxy is a proxy the program does not use, and where the machine
// names it: environment, system_settings or configuration_script.
type jsonPassedProxy struct {
	NamedBy string `json:"named_by"`
	// The variable, and null when the place is not the environment.
	Variable *string         `json:"variable"`
	Server   jsonProxyServer `json:"server"`
}

// programRouteOf carries a program's row across.
func programRouteOf(finding report.Finding) *jsonProgramRoute {
	if finding.ProgramRoute == nil {
		return nil
	}
	route := *finding.ProgramRoute
	body := jsonProgramRoute{
		Program:     route.Program,
		Path:        route.Path,
		Route:       route.Route.String(),
		DecidedBy:   optional(route.DecidedBy.String()),
		Setting:     optional(route.Setting),
		SettingFile: optional(route.SettingFile),
		Proxy:       proxyServerOrNil(route.Proxy),
		Detail:      optional(route.Detail),
		Caveats:     append([]string{}, route.Caveats...),
		Fix:         fixOf(route.Fix),
	}
	if route.GoesPast != nil {
		body.GoesPast = &jsonPassedProxy{
			NamedBy:  route.GoesPast.NamedBy.String(),
			Variable: optional(route.GoesPast.Variable),
			Server:   proxyServerOf(route.GoesPast.Server),
		}
	}
	return &body
}

func programRouteFrom(j *jsonProgramRoute) *report.ProgramRoute {
	if j == nil {
		return nil
	}
	route := &report.ProgramRoute{
		Program:     j.Program,
		Path:        j.Path,
		Route:       report.Route(j.Route),
		DecidedBy:   report.RouteDecider(orEmpty(j.DecidedBy)),
		Setting:     orEmpty(j.Setting),
		SettingFile: orEmpty(j.SettingFile),
		Detail:      orEmpty(j.Detail),
		Caveats:     copied(j.Caveats),
		Fix:         fixFrom(j.Fix),
	}
	if j.Proxy != nil {
		server := proxyServerFrom(*j.Proxy)
		route.Proxy = &server
	}
	if j.GoesPast != nil {
		route.GoesPast = &report.PassedProxy{
			NamedBy:  report.RouteDecider(j.GoesPast.NamedBy),
			Variable: orEmpty(j.GoesPast.Variable),
			Server:   proxyServerFrom(j.GoesPast.Server),
		}
	}
	return route
}
