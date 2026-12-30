package clamav

// LargeSize lets most tests use a smaller file: compressing 2 GB takes a while with the race detector.
var LargeSize = &largeSize

// FarSize does the same for the file with the virus at its end.
var FarSize = &farSize

// The last rules, to compare them with the files.
const (
	LastSignature = lastSignature
	LastRule      = lastRule
)
