//go:build !windows

package winsec

func protect(string) error { return nil }
