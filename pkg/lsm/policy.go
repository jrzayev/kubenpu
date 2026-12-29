package lsm

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

const (
	ModeOff     = "off"
	ModeAudit   = "audit"
	ModeEnforce = "enforce"

	maxNamespaceLength = 63
)

var namespacePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

type Policy struct {
	mode       string
	allowList  bool
	namespaces []string
}

func NewPolicy(mode string, allow, deny []string) (Policy, error) {
	switch mode {
	case ModeOff:
		return Policy{mode: ModeOff}, nil
	case ModeAudit, ModeEnforce:
	default:
		return Policy{}, fmt.Errorf("unknown LSM mode %q, want off, audit or enforce", mode)
	}

	if len(allow) > 0 && len(deny) > 0 {
		return Policy{}, errors.New("LSM allow and deny namespaces are both set, want exactly one list")
	}

	if len(allow) == 0 && len(deny) == 0 {
		return Policy{}, fmt.Errorf("LSM mode %s needs a list of allow or deny namespaces", mode)
	}

	p := Policy{mode: mode, allowList: len(allow) > 0, namespaces: slices.Concat(allow, deny)}

	for _, namespace := range p.namespaces {
		if len(namespace) > maxNamespaceLength || !namespacePattern.MatchString(namespace) {
			return Policy{}, fmt.Errorf("invalid LSM namespace %q", namespace)
		}
	}

	return p, nil
}

func (p Policy) Active() bool {
	return p.mode == ModeAudit || p.mode == ModeEnforce
}

func (p Policy) Mode() string {
	return p.mode
}

func (p Policy) Allows(namespace string) bool {
	return slices.Contains(p.namespaces, namespace) == p.allowList
}

func (p Policy) AllowsUnknown() bool {
	return !p.allowList
}

func (p Policy) String() string {
	list := "deny"
	if p.allowList {
		list = "allow"
	}

	return fmt.Sprintf("mode=%s %s=%s", p.mode, list, strings.Join(p.namespaces, ","))
}
