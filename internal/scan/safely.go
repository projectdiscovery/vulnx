package scan

import "fmt"

// safely runs read and turns a panic in it into an error: a reader's bug met by a file it did not expect costs
// what that file or step holds, not the whole scan (and with it the SBOM).
func safely(read func()) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("could not be read: vulnx failed on it (%v); please report this", p)
		}
	}()
	read()
	return nil
}
