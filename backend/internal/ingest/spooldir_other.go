//go:build !unix

package ingest

func checkSpoolDir(string) error { return nil }
