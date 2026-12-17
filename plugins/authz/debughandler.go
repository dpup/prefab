package authz

import (
	"net/http"
	"slices"
	"strings"
)

// DebugHandler renders information about registered policies and roles.
func (ap *AuthzPlugin) DebugHandler(resp http.ResponseWriter, req *http.Request) {
	resp.Header().Set("Content-Type", "text/plain; charset=utf-8")
	resp.Write([]byte("Authz Configuration\n"))
	resp.Write([]byte("===================\n\n\n"))

	resp.Write([]byte("Role Hierarchy\n"))
	resp.Write([]byte("--------------\n\n"))

	// Avoid picking up any roles that are known to be children,
	isChild := make(map[Role]bool)
	for child := range ap.roleParents {
		isChild[child] = true
	}

	roots := map[Role]bool{}

	// Collect potential roots from the role hierarchy.
	for _, parent := range ap.roleParents {
		if !isChild[parent] {
			roots[parent] = true
		}
	}

	// Collect potential roots from policies.
	for _, policy := range ap.policies {
		for role := range policy {
			if !isChild[role] {
				roots[role] = true
			}
		}
	}

	// Print role tree.
	tree := ap.RoleTree()
	for root := range roots {
		printTree(resp, tree, root, "", true, true)
	}

	resp.Write([]byte("\n\n\nPolicies\n"))
	resp.Write([]byte("--------\n\n"))

	ap.writePolicies(resp)
	ap.writeStrictMode(resp)
}

// writeStrictMode renders whether unannotated methods are denied and which
// methods are public.
func (ap *AuthzPlugin) writeStrictMode(resp http.ResponseWriter) {
	resp.Write([]byte("\nStrict Mode\n"))
	resp.Write([]byte("-----------\n\n"))
	if ap.requireAnnotations {
		resp.Write([]byte("  ON: methods without an authz annotation are denied unless public\n\n"))
	} else {
		resp.Write([]byte("  OFF: methods without an authz annotation are not authorized\n\n"))
	}

	public := make([]string, 0, len(builtinPublicServices)+len(ap.publicServices)+len(ap.publicMethods))
	for _, service := range builtinPublicServices {
		public = append(public, "/"+service+"/* (built-in)")
	}
	for service := range ap.publicServices {
		public = append(public, "/"+service+"/*")
	}
	for method := range ap.publicMethods {
		public = append(public, method)
	}
	slices.Sort(public)
	resp.Write([]byte("  Public methods:\n"))
	for _, entry := range public {
		resp.Write([]byte("    " + entry + "\n"))
	}
}

// writePolicies renders the policy table in a stable order. Wildcard policies
// apply to every action, so they are listed first and labelled.
func (ap *AuthzPlugin) writePolicies(resp http.ResponseWriter) {
	actions := make([]Action, 0, len(ap.policies))
	for action := range ap.policies {
		if action != ActionWildcard {
			actions = append(actions, action)
		}
	}
	slices.Sort(actions)
	if _, ok := ap.policies[ActionWildcard]; ok {
		actions = append([]Action{ActionWildcard}, actions...)
	}

	padding := 20
	for _, action := range actions {
		policy := ap.policies[action]
		label := pad(string(action), padding)
		if action == ActionWildcard {
			label += " (wildcard: applies to every action; deny always wins)"
		}
		resp.Write([]byte("  " + label + "\n"))
		roles := make([]Role, 0, len(policy))
		for role := range policy {
			roles = append(roles, role)
		}
		slices.Sort(roles)
		for _, role := range roles {
			resp.Write([]byte("    " + policy[role].String() + " " + string(role) + "\n"))
		}
		resp.Write([]byte("\n"))
	}
}

func printTree(resp http.ResponseWriter, tree map[Role][]Role, role Role, prefix string, isRoot, isTail bool) {
	if isRoot {
		resp.Write([]byte("  " + string(role) + "\n"))
	} else {
		if isTail {
			resp.Write([]byte(prefix + "└── " + string(role) + "\n"))
		} else {
			resp.Write([]byte(prefix + "├── " + string(role) + "\n"))
		}
	}
	children := tree[role]
	for i := range len(children) - 1 {
		printTree(resp, tree, children[i], prefix+getPrefix(isRoot, isTail), false, false)
	}
	if len(children) > 0 {
		printTree(resp, tree, children[len(children)-1], prefix+getPrefix(isRoot, isTail), false, true)
	}
}

func getPrefix(isRoot, isTail bool) string {
	if isRoot {
		return "  "
	}
	if isTail {
		return "    "
	}
	return "│   "
}

func pad(str string, n int) string {
	padding := n - len(str)
	if padding <= 0 {
		return str
	}
	var sb strings.Builder
	sb.Grow(n)
	sb.WriteString(str)
	sb.WriteString(strings.Repeat(" ", padding))
	return sb.String()
}
