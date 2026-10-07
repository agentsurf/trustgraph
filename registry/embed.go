// Package classes carries the class registry inside the binary, so one
// binary works with no files beside it.
package classes

import "embed"

// FS holds every class file, at the same paths as on disk.
//
//go:embed */*.yaml
var FS embed.FS
