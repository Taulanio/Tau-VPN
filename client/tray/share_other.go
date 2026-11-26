//go:build !windows

package main

import "os"

// openShared — на macOS/Linux переименование открытого файла и так разрешено.
func openShared(p string) (*os.File, error) { return os.Open(p) }

const agentExeName = "tunnel-agent"
