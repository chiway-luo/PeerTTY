package localssh

import (
	"os"

	"peertty/internal/identitystate"
)

// POSIX mode bits cannot prevent inherited NTFS access. Create the key with a
// protected owner-only DACL before writing even its first byte.
func createLoginKeyFile(path string) (*os.File, error) {
	return identitystate.CreatePrivateKeyFile(path)
}
