//go:build !unix

package main

import "os"

// lockDir is only needed on the router.
func lockDir(string) (*os.File, bool) { return nil, false }
