package witness

import (
	"context"
	"time"
)

// VerifyBundle checks the stored proof without the app: the bundle's digest is
// recomputed from its own claims, the timestamp token is checked offline, and
// the transparency-log entry is checked from the proof it carries.
//
// It is the answer to "is this proof file genuine?" and it works with no folder,
// no URL, no store and no private key. Verify adds the other question — "does
// the app still match this version?" — without turning a normal code change into
// a broken proof.
func VerifyBundle(ctx context.Context, b Bundle) VerifyResult {
	res := CheckBundle(b)

	// The date in the bundle is the owner's claim; the authority's genTime is
	// the checkable one. A large gap means a bad clock at snapshot time, and a
	// reader should know the difference before quoting the date.
	if b.TSA != nil && b.Created != "" {
		if t, ok := AttestedTime(b); ok {
			claimed, cerr := time.Parse(time.RFC3339, b.Created)
			attested, aerr := time.Parse(time.RFC3339, t)
			if cerr == nil && aerr == nil {
				if skew := claimed.Sub(attested); skew > 10*time.Minute || skew < -10*time.Minute {
					res.Problems = append(res.Problems, "the bundle's claimed date is "+skew.Round(time.Minute).String()+" from the authority's attested time")
				}
			}
			res.AttestedTime = t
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

// Verify answers both questions. The proof half is VerifyBundle; the subject
// half is CompareSubject. Callers that want a proof checked while the app is
// gone should use VerifyBundle.
func Verify(ctx context.Context, b Bundle, current Subject) VerifyResult {
	res := VerifyBundle(ctx, b)
	res.SubjectChecked = true
	res.MatchesCurrent, res.Changed = CompareSubject(b, current)
	return res
}

// VerifyProofOffline checks a bundle with no network and no subject: bundle
// integrity, the timestamp token, and the log proof carried inside the bundle.
// It is the recipient's check for a proof file they were sent.
func VerifyProofOffline(b Bundle) VerifyResult {
	res := CheckBundle(b)
	if b.TSA == nil {
		res.Problems = append(res.Problems, "no timestamp authority token")
	} else {
		ok, problems := VerifyTSA(b)
		res.TSA = ok
		res.Problems = append(res.Problems, problems...)
	}
	if b.Rekor == nil {
		res.Problems = append(res.Problems, "no transparency-log entry")
	} else if b.Rekor.Body == "" || b.Rekor.PublicKey == "" {
		res.Problems = append(res.Problems, "this legacy log entry cannot be checked offline: it carries no entry body or public key")
	} else if problems := verifyRekorOffline(b); len(problems) > 0 {
		res.Problems = append(res.Problems, problems...)
	} else {
		res.Rekor = true
	}
	if at, ok := AttestedTime(b); ok {
		res.AttestedTime = at
	}
	res.OK = res.Digest && res.TSA && res.Rekor
	return res
}

// VerifyOffline checks a bundle's internal claims without the network: the
// digest still matches everything the bundle claims, the timestamp token is
// trusted, and — for a bundle new enough to carry the entry and the public key —
// the log entry is sound.
//
// It is what a pack needs: a bundle can be present in a zip and still be edited,
// backdated or unsigned, and "we included it" is not a proof.
func VerifyOffline(b Bundle) (bool, []string) {
	res := VerifyProofOffline(b)
	return res.OK, res.Problems
}
