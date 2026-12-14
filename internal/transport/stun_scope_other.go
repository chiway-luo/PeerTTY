//go:build !darwin && !linux && (!windows || (!amd64 && !arm64))

package transport

func platformScopedLookup() scopedLookup { return nil }
