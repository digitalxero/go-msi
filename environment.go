package msi

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// msiEnvironmentWidth is the width of the Environment.Name and Value columns.
const msiEnvironmentWidth = 255

// validate checks the entry against the rules of the Windows Installer
// Environment table.
func (e environmentEntry) validate() error {
	bare := strings.TrimLeft(e.name, "=+-!*")
	prefix := e.name[:len(e.name)-len(bare)]
	actions := 0
	for _, p := range "=+-!*" {
		n := strings.Count(prefix, string(p))
		if n > 1 {
			return fmt.Errorf("name %q repeats the prefix %q", e.name, p)
		}
		if strings.ContainsRune("=+!", p) {
			actions += n
		}
	}
	switch {
	case actions > 1:
		return fmt.Errorf("name %q: the prefixes =, + and ! are mutually exclusive", e.name)
	case bare == "":
		return fmt.Errorf("name %q has no variable name", e.name)
	case strings.ContainsAny(bare, "=\x00"):
		return fmt.Errorf("variable name %q must not contain = or NUL", bare)
	case strings.ContainsRune(e.value, 0):
		return fmt.Errorf("value of %q must not contain NUL", bare)
	case utf8.RuneCountInString(e.name) > msiEnvironmentWidth,
		utf8.RuneCountInString(e.value) > msiEnvironmentWidth:
		return fmt.Errorf("name and value of %.40q must not exceed %d characters", bare, msiEnvironmentWidth)
	}
	// A change to part of a variable would replace all of PATH without [~], which
	// can leave the computer unable to boot.
	if strings.EqualFold(bare, "PATH") && !strings.Contains(e.value, "[~]") {
		return fmt.Errorf("value of %q must add one entry with [~]: replacing PATH loses it", bare)
	}
	if !strings.Contains(e.value, "[~]") {
		return nil
	}
	if strings.Contains(prefix, "+") {
		return fmt.Errorf("name %q: the prefix + excludes [~] in the value", e.name)
	}
	return validateEnvironmentPart(bare, e.value)
}

// validateEnvironmentPart checks a value that extends a variable: "[~]" at one
// end, then a separator, then a single value.
func validateEnvironmentPart(name, value string) error {
	rest, appended := strings.CutPrefix(value, "[~]")
	if !appended {
		var prepended bool
		if rest, prepended = strings.CutSuffix(value, "[~]"); !prepended {
			return fmt.Errorf("value of %q may hold [~] only at its start or end", name)
		}
	}
	if strings.Contains(rest, "[~]") {
		return fmt.Errorf("value of %q may hold [~] only once", name)
	}
	var separator rune
	var size int
	if appended {
		separator, size = utf8.DecodeRuneInString(rest)
		rest = rest[size:]
	} else {
		separator, size = utf8.DecodeLastRuneInString(rest)
		rest = rest[:len(rest)-size]
	}
	// a bracket here belongs to a property reference: the separator is missing
	if rest == "" || separator == '[' || separator == ']' {
		return fmt.Errorf("value of %q needs a separator and a value next to [~]", name)
	}
	// Windows splits PATH on ";" only: any other separator damages its last entry
	if separator != ';' && strings.EqualFold(name, "PATH") {
		return fmt.Errorf("value of %q must use the separator \";\", not %q", name, separator)
	}
	if strings.ContainsRune(rest, separator) {
		return fmt.Errorf("value of %q may hold only one value, without the separator %q", name, separator)
	}
	return nil
}
