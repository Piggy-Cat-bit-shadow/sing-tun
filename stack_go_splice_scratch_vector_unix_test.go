//go:build (linux && !android) || (darwin && !ios)

package tun

// goIovecBase reads the buffer a splice iovec points at. The vector type is the platform's:
// unix.Iovec on the Unix builds, windows.WSABuf on Windows, so the scratch ownership assertions
// need one accessor per vector layout.

func goIovecBase(vector goIOVector) *byte {
	return vector.Base
}
