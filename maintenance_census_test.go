package tun

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestEveryPeriodicMechanismIsRegistered is the in-package half of scripts/maintenance-census.py: the same question, asked
// by `go test` so a developer who never runs the script still gets the gate.
//
// The read-buffer pool shipped for months with a reclamation condition that could never be met on a busy interface, and
// nothing in this package asked "which periodic wake-ups exist, who owns each, and how does each end". The census document
// is the answer; this test is what keeps it true.
func TestEveryPeriodicMechanismIsRegistered(t *testing.T) {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`time\.NewTicker\(`),
		regexp.MustCompile(`time\.AfterFunc\(`),
		regexp.MustCompile(`time\.NewTimer\(`),
		regexp.MustCompile(`func \(s \*goReadSlots\) (sleep|release)\(\)`),
	}
	doc, err := os.ReadFile(filepath.Join("docs", "maintenance-census.md"))
	require.NoError(t, err, "the census document is the artifact, not this test")
	row := regexp.MustCompile("`([^`:]+):(\\d+)`")

	registered := make(map[string]struct{})
	for _, line := range strings.Split(string(doc), "\n") {
		if match := row.FindStringSubmatch(line); match != nil {
			registered[match[1]+":"+match[2]] = struct{}{}
		}
	}
	require.NotEmpty(t, registered, "the census must list at least one mechanism")

	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	found := make(map[string]struct{})
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		content, readErr := os.ReadFile(name)
		require.NoError(t, readErr)
		for number, line := range strings.Split(string(content), "\n") {
			for _, pattern := range patterns {
				if pattern.MatchString(line) {
					found[filepath.ToSlash(name)+":"+strconv.Itoa(number+1)] = struct{}{}
					break
				}
			}
		}
	}
	require.NotEmpty(t, found, "the scanner must see this package's own mechanisms")

	for coordinate := range found {
		_, ok := registered[coordinate]
		require.True(t, ok, "%s is a periodic mechanism that docs/maintenance-census.md does not register; "+
			"either register it or explain in the document why it does not need one", coordinate)
	}
}
