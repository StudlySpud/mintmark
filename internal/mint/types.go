package mint

import "strings"

// TypeInfo is one secret type of F3: its size parameter ("" for none), the parameter's bounds,
// and what the value looks like. Validation and GET /v1/types both read Types, so the two
// cannot differ (F36).
type TypeInfo struct {
	Type      string
	Parameter string // "bytes", "length", or "" for none
	Min, Max  int    // the parameter's bounds; 0 when there is no parameter
	Output    string
}

// Types is F3's table, in F3's order.
var Types = []TypeInfo{
	{TypeBase64, "bytes", MinSize, MaxSize, "standard base64 with padding"},
	{TypeBase64URL, "bytes", MinSize, MaxSize, "URL-safe base64, no padding"},
	{TypeHex, "bytes", MinSize, MaxSize, "lowercase hex"},
	{TypeAlphanumeric, "length", MinSize, MaxSize, "A-Z a-z 0-9, uniform"},
	{TypeUUID, "", 0, 0, "UUID version 4"},
}

// typeInfo returns the entry for t.
func typeInfo(t string) (TypeInfo, bool) {
	for _, ti := range Types {
		if ti.Type == t {
			return ti, true
		}
	}
	return TypeInfo{}, false
}

// typeNames is "base64, base64url, hex, alphanumeric, uuid", for the refusal of an unknown type.
func typeNames() string {
	names := make([]string, len(Types))
	for i, ti := range Types {
		names[i] = ti.Type
	}
	return strings.Join(names, ", ")
}
