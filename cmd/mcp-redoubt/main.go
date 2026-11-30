package main

import (
	"fmt"
	"os"
)

var version = "0.1.0-dev"

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		fmt.Fprintf(os.Stderr, "mcp-redoubt %s\n", version)
		return
	}
	fmt.Fprintln(os.Stderr, "mcp-redoubt: fail-closed runtime guard and audit proxy for MCP")
	fmt.Fprintln(os.Stderr, "usage: mcp-redoubt <wrap|serve|pin|audit|doctor|version> [flags]")
}
