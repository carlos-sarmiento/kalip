// Package skills embeds Kalip's companion agent skills so the MCP endpoint
// serves exactly the files in this directory.
package skills

import _ "embed"

// Kalip is skills/kalip/SKILL.md.
//
//go:embed kalip/SKILL.md
var Kalip []byte
