package cpe

import "strings"

type Item struct {
	Part      string
	Vendor    string
	Product   string
	Version   string
	Update    string
	Edition   string
	Language  string
	SwEdition string
	TargetSw  string
	TargetHw  string
	Other     string
}

func Parse(raw string) (Item, bool) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "cpe:2.3:") {
		return Item{}, false
	}
	fields := splitEscaped(raw[len("cpe:2.3:"):])
	if len(fields) < 11 {
		return Item{}, false
	}
	return Item{
		Part:      fields[0],
		Vendor:    fields[1],
		Product:   fields[2],
		Version:   fields[3],
		Update:    fields[4],
		Edition:   fields[5],
		Language:  fields[6],
		SwEdition: fields[7],
		TargetSw:  fields[8],
		TargetHw:  fields[9],
		Other:     fields[10],
	}, true
}

func (i Item) WithVersion(version string) Item {
	i.Version = sanitizeVersion(version)
	return i
}

func (i Item) String() string {
	fields := []string{
		i.Part, i.Vendor, i.Product, i.Version, i.Update, i.Edition,
		i.Language, i.SwEdition, i.TargetSw, i.TargetHw, i.Other,
	}
	for index, value := range fields {
		if value == "" {
			fields[index] = "*"
		}
	}
	return "cpe:2.3:" + strings.Join(fields, ":")
}

func (i Item) HasConcreteProduct() bool {
	return i.Vendor != "" && i.Vendor != "*" && i.Product != "" && i.Product != "*"
}

func sanitizeVersion(version string) string {
	version = strings.TrimSpace(version)
	version = strings.ReplaceAll(version, ":", "\\:")
	if version == "" {
		return "*"
	}
	return version
}

func splitEscaped(raw string) []string {
	var fields []string
	var current strings.Builder
	escaped := false
	for _, char := range raw {
		switch {
		case escaped:
			current.WriteRune(char)
			escaped = false
		case char == '\\':
			current.WriteRune(char)
			escaped = true
		case char == ':':
			fields = append(fields, current.String())
			current.Reset()
		default:
			current.WriteRune(char)
		}
	}
	fields = append(fields, current.String())
	return fields
}
