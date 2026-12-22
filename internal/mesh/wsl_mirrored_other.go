//go:build !linux

package mesh

func detectWSL2Mirrored() bool {
	return false
}
