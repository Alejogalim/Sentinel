package witness

import "context"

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
