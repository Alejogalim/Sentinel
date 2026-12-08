package witness

import (
	"context"
	"time"
)

// Verify checks a bundle against the subject as it is now, then checks both
// external proofs. It is the one place that decides what "verified" means:
// the content must be unchanged, the timestamp must check out, and the log must
// contain our entry — all three, or the bundle is not verified.
//
// VerifyTSA needs no network (the FreeTSA certificates are embedded), so the
// timestamp half works on a machine with networking off. Rekor verification
// needs the network, which is why the two halves are reported separately instead
// of collapsing into one boolean.
func Verify(ctx context.Context, b Bundle, current Subject) VerifyResult {
	res := CheckSubject(b, current)

	// The date in the bundle is the owner's claim; the authority's genTime is
	// the checkable one. A large gap means a bad clock at snapshot time, and a
	// reader should know the difference before quoting the date.
	if b.TSA != nil && b.TSA.GenTime != "" && b.Created != "" {
		claimed, cerr := time.Parse(time.RFC3339, b.Created)
		attested, aerr := time.Parse(time.RFC3339, b.TSA.GenTime)
		if cerr == nil && aerr == nil {
			if skew := claimed.Sub(attested); skew > 10*time.Minute || skew < -10*time.Minute {
				res.Problems = append(res.Problems, "the bundle's claimed date is "+skew.Round(time.Minute).String()+" from the authority's attested time")
			}
		}
	}

	if b.TSA == nil {
		res.Problems = append(res.Problems, "no timestamp authority token")
	} else {
		ok, problems := VerifyTSA(b)
		res.TSA = ok
		res.Problems = append(res.Problems, problems...)
	}

	if b.Rekor == nil {
		res.Problems = append(res.Problems, "no transparency-log entry")
	} else {
		ok, problems := VerifyRekor(ctx, b)
		res.Rekor = ok
		res.Problems = append(res.Problems, problems...)
	}

	res.OK = res.Digest && res.TSA && res.Rekor
	return res
}
