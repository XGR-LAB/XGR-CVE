package fuzz

func BoundedVariants(base string, markers []string, maxVariants int) []string {
	if maxVariants <= 0 {
		maxVariants = 8
	}
	out := make([]string, 0, maxVariants)
	for _, mk := range markers {
		if len(out) >= maxVariants {
			break
		}
		out = append(out, base+mk)
	}
	return out
}
