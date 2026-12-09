package perimeter

import "strings"

// routePolicy returns the policy that applies to a normalized path: the longest
// configured prefix wins, and a path no route names is browser policy.
func routePolicy(routes []Route, p string) string {
	mode := RouteBrowser
	best := -1
	for _, r := range routes {
		prefix := strings.TrimSpace(r.Prefix)
		if prefix == "" || !strings.HasPrefix(p, prefix) {
			continue
		}
		if len(prefix) <= best {
			continue
		}
		best = len(prefix)
		if r.Mode == RouteAPI {
			mode = RouteAPI
		} else {
			mode = RouteBrowser
		}
	}
	return mode
}

// policyName maps the api flag back to the mode label a client row reports.
func policyName(api bool) string {
	if api {
		return RouteAPI
	}
	return RouteBrowser
}

// routePolicy maps one path through the gateway's current routes.
func (g *Gateway) routePolicy(p string) string {
	return routePolicy(g.config().Routes, p)
}
