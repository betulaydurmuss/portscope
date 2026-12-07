// Package attack holds the MITRE ATT&CK techniques that an exposed
// service invites.
package attack

import "strings"

// Tactic names, in matrix order.
const (
	Reconnaissance   = "Reconnaissance"
	InitialAccess    = "Initial Access"
	CredentialAccess = "Credential Access" //nolint:gosec // tactic name, not a credential
	LateralMovement  = "Lateral Movement"
)

// Tactics lists every tactic the catalog uses, in matrix order.
var Tactics = []string{Reconnaissance, InitialAccess, CredentialAccess, LateralMovement}

// Technique is one ATT&CK technique or sub-technique.
type Technique struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Tactic string `json:"tactic"`
}

// URL links to the technique page on attack.mitre.org.
func (t Technique) URL() string {
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(t.ID, ".", "/") + "/"
}

var catalog = []Technique{
	{"T1592.002", "Gather Victim Host Information: Software", Reconnaissance},
	{"T1190", "Exploit Public-Facing Application", InitialAccess},
	{"T1133", "External Remote Services", InitialAccess},
	{"T1110", "Brute Force", CredentialAccess},
	{"T1021.004", "Remote Services: SSH", LateralMovement},
	{"T1021.005", "Remote Services: VNC", LateralMovement},
	{"T1210", "Exploitation of Remote Services", LateralMovement},
}

// All returns the catalog in matrix order.
func All() []Technique {
	out := make([]Technique, len(catalog))
	copy(out, catalog)
	return out
}

// Lookup returns the technique with the given ID.
func Lookup(id string) (Technique, bool) {
	for _, t := range catalog {
		if t.ID == id {
			return t, true
		}
	}
	return Technique{}, false
}

// MustLookup is Lookup for IDs known at compile time.
func MustLookup(id string) Technique {
	t, ok := Lookup(id)
	if !ok {
		panic("attack: unknown technique " + id)
	}
	return t
}
