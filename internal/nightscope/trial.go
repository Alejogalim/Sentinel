package nightscope

import "time"

// TrialDays is the local evaluation period. It is long enough to run a real
// sweep or two, and short enough that it is not a substitute for a licence.
const TrialDays = 14

// TrialEnds is the instant a trial that started at t ends. A zero start has no
// end, which the UI reads as "not started".
func TrialEnds(t time.Time) time.Time {
	if t.IsZero() {
		return time.Time{}
	}
	return t.Add(time.Duration(TrialDays) * 24 * time.Hour)
}

// TrialActive reports whether the local trial is running at now.
func TrialActive(started, now time.Time) bool {
	return !started.IsZero() && now.Before(TrialEnds(started))
}

// TrialDaysLeft rounds up, so the last few hours still read as "1 day left"
// rather than "0 days left".
func TrialDaysLeft(started, now time.Time) int {
	if !TrialActive(started, now) {
		return 0
	}
	left := TrialEnds(started).Sub(now)
	days := int(left / (24 * time.Hour))
	if left > time.Duration(days)*24*time.Hour {
		days++
	}
	return days
}
