package daemon

import "slices"

// groupPreviewYC returns at most ten distinct members, selected and UDP first.
func groupPreviewYC(all []string, selected, udp string) []string {
	const limit = 10
	if len(all) == 0 {
		return nil
	}
	result := make([]string, 0, min(limit, len(all)))
	for _, tag := range []string{selected, udp} {
		if tag != "" && slices.Contains(all, tag) && !slices.Contains(result, tag) {
			result = append(result, tag)
		}
	}
	for _, tag := range all {
		if len(result) == limit {
			break
		}
		if !slices.Contains(result, tag) {
			result = append(result, tag)
		}
	}
	return result
}
