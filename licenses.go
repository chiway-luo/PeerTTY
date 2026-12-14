// Package peertty embeds the license texts for single-file distributions.
package peertty

import (
	_ "embed"
	"fmt"
	"io"
)

//go:embed LICENSE
var license string

//go:embed THIRD_PARTY_NOTICES.txt
var thirdPartyNotices string

// WriteLicenses prints the project license followed by the upstream notices.
func WriteLicenses(w io.Writer) error {
	_, err := fmt.Fprint(w, "PeerTTY\nCopyright 2026 The PeerTTY Authors\n\n", license, "\n", thirdPartyNotices)
	return err
}
