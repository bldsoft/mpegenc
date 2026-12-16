package utils

func DropPrefix[T any](items []T, n int) []T {
	clear(items[:n])
	if n == len(items) {
		return items[:0]
	}
	return items[n:]
}
