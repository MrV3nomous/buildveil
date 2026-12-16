package secret

import (
	"strings"
	"testing"
)

func BenchmarkDetect(b *testing.B) {
	line := "SERVICE_TOKEN=" + strings.Repeat("aZ8x7Q2m5N9p4R6t", 4)
	b.ReportAllocs()
	b.SetBytes(int64(len(line)))
	for index := 0; index < b.N; index++ {
		Detect(line)
	}
}
