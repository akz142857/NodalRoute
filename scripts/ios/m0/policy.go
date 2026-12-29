package libbox

import (
	"encoding/json"
	"net/netip"
	"os"
	"reflect"
	"strconv"
	"strings"
)

// The only extension to the strict one-node profile is a closed, bounded
// language. Rebuild the runtime from typed fields, never pass through JSON.
type mobilePolicy struct {
	Mode  string       `json:"mode"`
	DNS   string       `json:"dns"`
	Rules []mobileRule `json:"rules"`
}

type mobileRule struct {
	Domain   []string `json:"domain,omitempty"`
	Suffix   []string `json:"domain_suffix,omitempty"`
	CIDR     []string `json:"ip_cidr,omitempty"`
	Port     uint16   `json:"port,omitempty"`
	Network  string   `json:"network,omitempty"`
	Action   string   `json:"action"`
	Outbound string   `json:"outbound,omitempty"`
}

func (r mobileRule) valid(groups map[string]bool) bool {
	if r.Network != "" && r.Network != "tcp" && r.Network != "udp" || r.Port == 53 {
		return false
	}
	n := len(r.Domain) + len(r.Suffix) + len(r.CIDR)
	if n > 1 || n == 0 && r.Port == 0 {
		return false
	}
	if len(r.CIDR) == 1 {
		p, err := netip.ParsePrefix(r.CIDR[0])
		if err != nil || p.Bits() == 0 || p != p.Masked() || p.Addr().Is4In6() {
			return false
		}
	}
	for _, names := range [][]string{r.Domain, r.Suffix} {
		if len(names) > 0 {
			host := names[0]
			if !validHost(host) || strings.ToLower(host) != host || strings.Contains(host, ":") {
				return false
			}
			if _, err := netip.ParseAddr(host); err == nil {
				return false
			}
		}
	}
	switch r.Action {
	case "reject":
		return r.Outbound == ""
	case "route":
		if _, ok := groups[r.Outbound]; ok {
			groups[r.Outbound] = true
			return true
		}
		return r.Outbound == "probe" || r.Outbound == "direct" && len(r.CIDR) == 1
	}
	return false
}

// Expose the same validated structure to both engines. Only the reference
// engine serializes it to a sing-box runtime configuration.
type resolvedPlan struct {
	Policy mobilePolicy
	Nodes  []profileEndpoint
	Base   string
}

func parsePlan(data []byte, vpn bool) (*resolvedPlan, error) {
	if len(data) == 0 || len(data) > MaxConfig {
		return nil, os.ErrInvalid
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(data, &raw) != nil {
		return nil, os.ErrInvalid
	}
	blob, present := raw["nr_policy"]
	if !present {
		if vpn {
			return nil, os.ErrInvalid
		}
		base, err := checkedProfile(data, nil)
		if err != nil {
			return nil, err
		}
		var doc struct{ Outbounds []profileEndpoint }
		if err = json.Unmarshal([]byte(base), &doc); err != nil {
			return nil, err
		}
		return &resolvedPlan{Base: base, Nodes: doc.Outbounds}, nil
	}
	var policy mobilePolicy
	if json.Unmarshal(blob, &policy) != nil || len(policy.Rules) > 64 || policy.Rules == nil ||
		!(policy.Mode == "global" && len(policy.Rules) == 0 || policy.Mode == "rule") ||
		!(policy.DNS == "quad9" || policy.DNS == "cloudflare" || policy.DNS == "google" || policy.DNS == "custom" || policy.DNS == "doh" || policy.DNS == "dot") {
		return nil, os.ErrInvalid
	}
	canonical, err := json.Marshal(policy)
	var supplied, expected any
	if err != nil || json.Unmarshal(blob, &supplied) != nil || json.Unmarshal(canonical, &expected) != nil || !reflect.DeepEqual(supplied, expected) {
		return nil, os.ErrInvalid
	}
	delete(raw, "nr_policy")
	// Each resolved group carries one complete node document. Never accept
	// external tags, nested policies or an arbitrary outbound from a feed.
	var members []json.RawMessage
	if extra, ok := raw["nr_groups"]; ok {
		if json.Unmarshal(extra, &members) != nil || len(members) == 0 || len(members) > 4 {
			return nil, os.ErrInvalid
		}
		delete(raw, "nr_groups")
	}
	base, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	validated, err := checkedProfile(base, nil)
	if err != nil {
		return nil, err
	}
	var doc struct{ Outbounds []profileEndpoint }
	if err = json.Unmarshal([]byte(validated), &doc); err != nil {
		return nil, err
	}
	groups := make(map[string]bool)
	for i, member := range members {
		clean, err := checkedProfile(member, nil)
		if err != nil {
			return nil, err
		}
		var target struct{ Outbounds []profileEndpoint }
		if json.Unmarshal([]byte(clean), &target) != nil || len(target.Outbounds) != 1 {
			return nil, os.ErrInvalid
		}
		node := target.Outbounds[0]
		node.Tag = "g" + strconv.Itoa(i)
		groups[node.Tag] = false
		doc.Outbounds = append(doc.Outbounds, node)
	}
	for _, r := range policy.Rules {
		if !r.valid(groups) {
			return nil, os.ErrInvalid
		}
	}
	for _, used := range groups {
		if !used {
			return nil, os.ErrInvalid
		}
	}
	return &resolvedPlan{Policy: policy, Nodes: doc.Outbounds, Base: validated}, nil
}

func policyProfile(data []byte, vpn bool) (string, error) {
	plan, err := parsePlan(data, vpn)
	if err != nil {
		return "", err
	}
	policy := plan.Policy
	if policy.Mode == "" {
		return plan.Base, nil
	}
	var doc map[string]any
	if err = json.Unmarshal([]byte(plan.Base), &doc); err != nil {
		return "", err
	}
	for _, node := range plan.Nodes[1:] {
		doc["outbounds"] = append(doc["outbounds"].([]any), node)
	}
	sniff, direct := false, false
	for _, r := range policy.Rules {
		sniff = sniff || len(r.Domain)+len(r.Suffix) > 0
		direct = direct || r.Outbound == "direct"
	}
	rules := []any{map[string]any{"port": 53, "action": "route", "outbound": "probe"}}
	if sniff {
		rules = append(rules, map[string]any{"action": "sniff", "sniffer": []string{"http", "tls", "quic"}, "timeout": "2s"})
	}
	if direct {
		doc["outbounds"] = append(doc["outbounds"].([]any), map[string]any{"type": "direct", "tag": "direct"})
	}
	for _, r := range policy.Rules {
		rules = append(rules, r)
	}
	doc["route"] = map[string]any{"final": "probe", "rules": rules}
	config, err := json.Marshal(doc)
	return string(config), err
}
