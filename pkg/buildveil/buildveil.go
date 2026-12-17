package buildveil

import (
	"github.com/MrV3nomous/buildveil/internal/scan"
)

type Options = scan.Options
type Result = scan.Result
type Finding = scan.Finding
type FileEntry = scan.FileEntry
type Summary = scan.Summary

type Scanner struct{}

func (Scanner) Scan(options Options) (Result, error) {
	return scan.Run(options)
}

func Scan(options Options) (Result, error) {
	return scan.Run(options)
}
